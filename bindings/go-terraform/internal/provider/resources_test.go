package provider

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

const (
	symmetric = "kmip_symmetric_key"
	pair      = "kmip_key_pair"
	secret    = "kmip_secret_data"
)

// with is a configuration with some of it changed.
func with(config, changes values) values {
	out := maps.Clone(config)
	maps.Copy(out, changes)
	return out
}

func aes(name string) values {
	return values{"name": name, "algorithm": "AES", "length": 256, "usage": []string{"Encrypt", "Decrypt"}}
}

// A server of KMIP 3.0 that names its objects by references takes nothing else
// back: the provider keeps which they are, apart from the attributes.
func TestAnObjectNamedByAReference(t *testing.T) {
	kms := startFake(t)
	fmt.Fprintln(kms.in, "references")
	var port int
	if _, err := fmt.Fscanf(kms.out, "references %d\n", &port); err != nil {
		t.Fatal(err)
	}
	c := kms.core(t, port)
	config := with(aes("payments"), values{"custom_attributes": map[string]string{"team": "payments"}})
	state := c.make(symmetric, config)
	config = with(config, values{"name": "payments-2027", "custom_attributes": map[string]string{"cost": "42"}})
	state = c.change(symmetric, state, config)
	found, diagnostics := c.data(values{"name": "payments-2027"})
	none(t, diagnostics)
	equal(t, "id", found.text(t, "id"), state.text(t, "id"))

	// A state that does not say it, as those of 1.5.1, says it once it is read; and
	// the object is not lost if it is not.
	state.private = nil
	state = c.settled(symmetric, state, config)
	if !strings.Contains(string(state.private), `"id"`) {
		t.Fatalf("kept: %s", state.private)
	}
	state.private = nil
	c.destroy(symmetric, state)
	if _, diagnostics = c.data(values{"name": "payments-2027"}); !failed(diagnostics) {
		t.Fatal("the key was not destroyed")
	}

	// By its identifier, as a person writes it.
	state = c.make(symmetric, config)
	_, diagnostics = c.data(values{"id": state.text(t, "id")})
	none(t, diagnostics)
	_, diagnostics = c.adopt(symmetric, state.text(t, "id"))
	none(t, diagnostics)

	state, diagnostics = c.adopt(symmetric, "name=payments-2027")
	none(t, diagnostics)
	c.destroy(symmetric, state)

	keys := values{"private_key_name": "signing", "public_key_name": "signing-public", "algorithm": "RSA", "length": 2048,
		"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"}}
	c.make(pair, keys)
	state, diagnostics = c.adopt(pair, "name=signing")
	none(t, diagnostics)
	state = c.change(pair, state, with(keys, values{"public_key_name": "verifying"}))
	c.destroy(pair, state)
	if _, diagnostics = c.data(values{"name": "verifying"}); !failed(diagnostics) {
		t.Fatal("the public key was not destroyed")
	}
}

// A key of any algorithm has the usage of the plan, one for HMAC codes too.
func TestAKeyForHMAC(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	state := c.make(symmetric, values{"name": "codes", "algorithm": "HMAC-SHA256", "length": 256,
		"usage": []string{"MAC Generate", "MAC Verify"}})
	c.destroy(symmetric, state)
}

// An identifier as text needs nothing kept: a state is as those of 1.5.1.
func TestAStateOfAnEarlierVersion(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	state := c.make(symmetric, aes("before"))
	if strings.Contains(string(state.private), `"id"`) {
		t.Fatalf("kept: %s", state.private)
	}
	state.private = nil
	state = c.change(symmetric, state, aes("after"))
	state.private = nil
	c.destroy(symmetric, state)
}

// The whole life of a key, in each version and encoding the server speaks:
// made, read, changed in place, and destroyed.
func TestSymmetricKey(t *testing.T) {
	for name, settings := range map[string]values{
		"KMIP 2.1 over TLS":           nil,
		"KMIP 3.0 over HTTPS":         {"transport": "ttlv-https", "kmip_version": "3.0"},
		"KMIP 3.0 in JSON over HTTPS": {"transport": "json-https"},
		"KMIP 3.0 in XML over HTTPS":  {"transport": "xml-https"},
	} {
		t.Run(name, func(t *testing.T) {
			kms := startFake(t)
			port := kms.https
			// The fake server over HTTPS serves one connection at a time, so
			// there only the provider looks; each check of settled is one.
			var other *server
			if settings == nil {
				port = kms.tls
				other = kms.client(t, port)
			}
			c := kms.core(t, port, settings)
			config := with(aes("payments"), values{"custom_attributes": map[string]string{"team": "payments", "example:tier": "gold"}})
			state := c.make(symmetric, config)
			equal(t, "state", state.text(t, "state"), "Active")
			equal(t, "activate", state.text(t, "activate"), "true")
			id := state.text(t, "id")

			// In place: another name, one attribute changed, one gone, one new.
			config = with(config, values{"name": "payments-2027", "custom_attributes": map[string]string{"team": "billing", "cost": "42"}})
			state = c.change(symmetric, state, config)
			equal(t, "id", state.text(t, "id"), id)
			found, diagnostics := c.data(values{"name": "payments-2027"})
			none(t, diagnostics)
			equal(t, "found by its new name", found.text(t, "id"), id)
			if other != nil {
				f := factsAt(t, other, id, "team", "cost", "example:tier")
				if len(f.names) != 1 || len(f.custom) != 2 || f.custom["x:team"] != "billing" || f.custom["x:cost"] != "42" {
					t.Fatalf("names %v, custom attributes %v", f.names, f.custom)
				}
			}
			// The same attribute written the other way, and back with another value.
			for _, custom := range []map[string]string{
				{"x:team": "billing", "cost": "42"}, {"team": "billing", "cost": "42"},
				{"x:team": "sales", "x:cost": "42"}, {"team": "billing", "cost": "42"},
			} {
				state = c.change(symmetric, state, with(config, values{"custom_attributes": custom}))
				equal(t, "custom_attributes", state.text(t, "custom_attributes"), fmt.Sprint(custom))
				if other == nil {
					continue
				}
				f := factsAt(t, other, id, "team", "cost")
				if want := custom["team"] + custom["x:team"]; f.custom["x:team"] != want || f.custom["x:cost"] != "42" {
					t.Fatalf("custom attributes %v, not those of %v", f.custom, custom)
				}
			}
			// Without any.
			state = c.change(symmetric, state, aes("payments-2027"))
			if other != nil {
				if f := factsAt(t, other, id, "team", "cost"); len(f.custom) != 0 {
					t.Fatalf("custom attributes left: %v", f.custom)
				}
			}

			// Each of the three KMIP cannot change replaces the key, and says so.
			for attribute, change := range map[string]any{"algorithm": "3DES", "length": 128, "usage": []string{"Encrypt"}} {
				to := c.plan(symmetric, state, with(aes("payments-2027"), values{attribute: change}))
				if len(to.replaces) != 1 || !strings.Contains(to.replaces[0], attribute) {
					t.Fatalf("%s replaces %v", attribute, to.replaces)
				}
				says(t, to.diagnostics, "will be destroyed on the server, for ever", "KMIP cannot change "+attribute, "skip_destroy")
			}

			to := c.plan(symmetric, state, nil)
			says(t, to.diagnostics, "will be destroyed on the server, for ever", "The resource is destroyed")
			c.destroy(symmetric, state)
			_, diagnostics = c.data(values{"id": id})
			says(t, diagnostics, "The server has no object "+id)
			if left := kms.stored(t); left != 0 {
				t.Fatalf("%d objects left", left)
			}
		})
	}
}

func TestActivation(t *testing.T) {
	kms := startFake(t)
	c, other := kms.core(t, kms.tls), kms.client(t, kms.tls)
	config := with(aes("later"), values{"activate": false})
	state := c.make(symmetric, config)
	equal(t, "state", state.text(t, "state"), "Pre-Active")

	state = c.change(symmetric, state, aes("later"))
	equal(t, "state", state.text(t, "state"), "Active")
	// KMIP has no way back: nothing is replaced, and the key stays Active.
	state = c.change(symmetric, state, config)
	equal(t, "state", state.text(t, "state"), "Active")

	// Revoked outside: said, not replaced, and never activated again.
	id := kmipkit.TextID(state.text(t, "id"))
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}
	must(other.Revoke(t.Context(), kmipkit.NewRevokeRequest(id, reason)))(t)
	state, diagnostics := c.read(symmetric, state)
	says(t, diagnostics, "is Deactivated", "terraform apply -replace")
	equal(t, "state", state.text(t, "state"), "Deactivated")
	to := c.plan(symmetric, state, aes("later"))
	if to.replaces != nil {
		t.Fatalf("a revoked key is replaced: %v", to.replaces)
	}
	_, diagnostics = c.apply(symmetric, state, to, aes("later"))
	says(t, diagnostics, "Deactivated, and KMIP has no way back to Active")
	c.destroy(symmetric, state)
}

// ceased is why the tests revoke an Active key: KMIP destroys no such one.
var ceased = kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}

func TestDrift(t *testing.T) {
	kms := startFake(t)
	c, other := kms.core(t, kms.tls), kms.client(t, kms.tls)
	config := with(aes("drifts"), values{"custom_attributes": map[string]string{"team": "a", "tier": "b"}})
	state := c.make(symmetric, config)
	id := kmipkit.TextID(state.text(t, "id"))

	// What others add is left alone; what they change or take away is seen.
	must(other.AddAttribute(t.Context(), kmipkit.NewAddAttributeRequest(id, kmipkit.Name("another"))))(t)
	must(other.AddAttribute(t.Context(), kmipkit.NewAddAttributeRequest(id, customAttribute("theirs", "1"))))(t)
	c.settled(symmetric, state, config)
	must(other.DeleteAttribute(t.Context(), kmipkit.NewDeleteAttributeRequest(id, customReference("tier"))))(t)
	must(other.ModifyAttribute(t.Context(), kmipkit.NewModifyAttributeRequest(id, kmipkit.Name("renamed"),
		kmipkit.WithReplacing(kmipkit.Name("drifts")))))(t)
	drifted, diagnostics := c.read(symmetric, state)
	none(t, diagnostics)
	equal(t, "name", drifted.text(t, "name"), "renamed")
	equal(t, "custom_attributes", drifted.text(t, "custom_attributes"), "map[team:a]")
	state = c.change(symmetric, drifted, config)
	f := factsAt(t, other, id.Text, "tier", "theirs")
	if f.custom["x:tier"] != "b" || f.custom["x:theirs"] != "1" || len(f.names) != 2 {
		t.Fatalf("names %v, custom attributes %v", f.names, f.custom)
	}

	// Destroyed outside: it leaves the state, and destroying it is no error.
	must(other.Retire(t.Context(), id, ceased))(t)
	c.destroy(symmetric, state)
	after, diagnostics := c.read(symmetric, state)
	none(t, diagnostics)
	if !after.IsNull() {
		t.Fatalf("destroyed outside, and in the state: %s", after)
	}
}

func TestSkipDestroy(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	state := c.make(symmetric, with(aes("kept"), values{"skip_destroy": true}))
	none(t, c.plan(symmetric, state, nil).diagnostics)
	c.destroy(symmetric, state)
	if left := kms.stored(t); left != 1 {
		t.Fatalf("%d objects on the server, not the one forgotten", left)
	}
}

func TestImport(t *testing.T) {
	kms := startFake(t)
	c, other := kms.core(t, kms.tls), kms.client(t, kms.tls)
	made := must(other.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("adopted"),
		kmipkit.WithAttribute(customAttribute("team", "old"))))(t)
	id := made.UniqueIdentifier.Text
	for _, from := range []string{id, "name=adopted"} {
		state, diagnostics := c.adopt(symmetric, from)
		none(t, diagnostics)
		equal(t, "id", state.text(t, "id"), id)
		// The configuration that says what it is changes nothing.
		c.settled(symmetric, state, with(aes("adopted"), values{"activate": false}))
		if from == id {
			continue
		}
		// One that says more changes it in place, and an attribute it had already too.
		state = c.change(symmetric, state, with(aes("adopted"), values{"custom_attributes": map[string]string{"team": "new"}}))
		equal(t, "state", state.text(t, "state"), "Active")
		if f := factsAt(t, other, id, "team"); len(f.custom) != 1 || f.custom["x:team"] != "new" {
			t.Fatalf("custom attributes %v", f.custom)
		}
	}

	_, diagnostics := c.adopt(symmetric, "nothing")
	says(t, diagnostics, "the server has no object nothing")
	_, diagnostics = c.adopt(symmetric, "name=nothing")
	says(t, diagnostics, `the server has no Symmetric Key named "nothing"`)
	_, diagnostics = c.adopt(secret, id)
	says(t, diagnostics, "is a Symmetric Key, not a Secret Data")
	// A server which takes a name twice.
	c, other = kms.core(t, kms.repeats), kms.client(t, kms.repeats)
	one := must(other.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("adopted")))(t)
	must(other.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("adopted")))(t)
	_, diagnostics = c.adopt(symmetric, "name=adopted")
	says(t, diagnostics, "2 of Symmetric Key named", one.UniqueIdentifier.Text)
}

func TestKeyPair(t *testing.T) {
	kms := startFake(t)
	// As the product the server says it is: a profile of the library, and in
	// another run its vendor alone.
	for name, settings := range map[string]values{
		"with the profile":    {"profile": "Cosmian KMS 5.30.0"},
		"with the vendor":     {"vendors": []string{"Cosmian KMS 5.30.0"}},
		"with only the names": {"vendors": []string{"cosmian"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, other := kms.core(t, kms.pairs, settings), kms.client(t, kms.pairs)
			config := values{
				"private_key_name": "signer", "public_key_name": "signer-public",
				"algorithm": "EC", "recommended_curve": "P-256",
				"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"},
				"custom_attributes": map[string]string{"team": "payments"},
			}
			state := c.make(pair, config)
			equal(t, "length", state.text(t, "length"), "256")
			equal(t, "state", state.text(t, "state"), "Active")
			equal(t, "public_key_state", state.text(t, "public_key_state"), "Active")
			private, public := state.text(t, "id"), state.text(t, "public_key_id")
			config = with(config, values{"public_key_name": "signer-verify", "custom_attributes": map[string]string{"team": "billing"}})
			state = c.change(pair, state, config)
			// The same one, written in the other way.
			config = with(config, values{"custom_attributes": map[string]string{"x:team": "billing"}})
			state = c.change(pair, state, config)
			for _, id := range []string{private, public} {
				if f := factsAt(t, other, id, "team"); f.custom["x:team"] != "billing" {
					t.Fatalf("custom attributes of %s: %v", id, f.custom)
				}
			}
			// What was changed, or removed, of the public key alone is put back.
			reference := customReference("team")
			must(other.ModifyAttribute(t.Context(), kmipkit.NewModifyAttributeRequest(kmipkit.TextID(public),
				customAttribute("team", "nobody"), kmipkit.WithReplacing(customAttribute("team", "billing")))))(t)
			drifted, diagnostics := c.read(pair, state)
			none(t, diagnostics)
			if drifted.Equal(state.Value) {
				t.Fatal("the change of the public key is not seen")
			}
			state = c.change(pair, drifted, config)
			must(other.DeleteAttribute(t.Context(), kmipkit.NewDeleteAttributeRequest(kmipkit.TextID(public), reference)))(t)
			drifted, diagnostics = c.read(pair, state)
			none(t, diagnostics)
			if drifted.Equal(state.Value) {
				t.Fatal("what the public key lost is not seen")
			}
			state = c.change(pair, drifted, config)
			if f := factsAt(t, other, public, "team"); f.custom["x:team"] != "billing" {
				t.Fatalf("custom attributes of the public key: %v", f.custom)
			}
			to := c.plan(pair, state, with(config, values{"recommended_curve": "P-384"}))
			says(t, to.diagnostics, "KMIP cannot change recommended_curve")

			for _, from := range []string{private, "name=signer", private + "," + public} {
				adopted, diagnostics := c.adopt(pair, from)
				none(t, diagnostics)
				equal(t, "public_key_id", adopted.text(t, "public_key_id"), public)
				c.change(pair, adopted, config)
			}
			_, diagnostics = c.adopt(pair, public)
			says(t, diagnostics, "is a Public Key, not a Private Key")
			_, diagnostics = c.adopt(pair, private+","+private)
			says(t, diagnostics, "is a Private Key, not a Public Key")

			// Without its public key the pair stays; without the private one it goes.
			must(other.Retire(t.Context(), kmipkit.TextID(public), ceased))(t)
			half, diagnostics := c.read(pair, state)
			says(t, diagnostics, "The public key "+public+" is not on the server")
			equal(t, "public_key_state", half.text(t, "public_key_state"), "Destroyed")
			if to := c.plan(pair, half, config); to.replaces != nil {
				t.Fatalf("replaces %v", to.replaces)
			}
			c.destroy(pair, half)
			after, diagnostics := c.read(pair, half)
			says(t, diagnostics, "The private key "+private+" is not on the server")
			if !after.IsNull() {
				t.Fatalf("destroyed, and in the state: %s", after)
			}
		})
	}
}

// A pair whose public key somebody left Pre-Active is not all Active, and is
// activated in place.
func TestHalfActivePair(t *testing.T) {
	kms := startFake(t)
	c, other := kms.core(t, kms.pairs), kms.client(t, kms.pairs)
	config := values{"private_key_name": "half", "public_key_name": "half-public", "activate": false,
		"algorithm": "EC", "recommended_curve": "P-256",
		"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"}}
	state := c.make(pair, config)
	private, public := state.text(t, "id"), state.text(t, "public_key_id")
	must(other.Activate(t.Context(), kmipkit.NewActivateRequest(kmipkit.TextID(private))))(t)
	adopted, diagnostics := c.adopt(pair, private)
	none(t, diagnostics)
	equal(t, "state", adopted.text(t, "state"), "Active")
	equal(t, "activate", adopted.text(t, "activate"), "false")
	state = c.change(pair, adopted, with(config, values{"activate": true}))
	equal(t, "public_key_state", state.text(t, "public_key_state"), "Active")
	if f := factsAt(t, other, public); f.state != kmipkit.StateActive {
		t.Fatalf("the public key is %s", f.state)
	}
}

func TestCustomAttributesThatAreWrong(t *testing.T) {
	c := newCore(t)
	for wanted, custom := range map[string]map[string]string{
		`"team" and "x:team" are the same`: {"team": "a", "x:team": "b"},
		`":team" is not one`:               {":team": "a"},
		`"team:" is not one`:               {"team:": "a"},
		`"" is not one`:                    {"": "a"},
	} {
		to := c.plan(symmetric, c.null(symmetric), with(aes("wrong"), values{"custom_attributes": custom}))
		says(t, to.diagnostics, wanted)
	}
}

func TestSecretData(t *testing.T) {
	kms := startFake(t)
	c, other := kms.core(t, kms.tls), kms.client(t, kms.tls)
	const password = "correct horse battery staple"
	config := values{"name": "db-password", "value_wo": password, "value_wo_version": 1}
	to := c.plan(secret, c.null(secret), config)
	none(t, to.diagnostics)
	state := c.make(secret, config)
	for what, one := range map[string]value{"the plan": to.value, "the state": state} {
		if strings.Contains(one.String(), password) || !one.attributes(t)["value_wo"].IsNull() {
			t.Fatalf("the secret is in %s: %s", what, one)
		}
	}
	equal(t, "type", state.text(t, "type"), "Password")
	id := kmipkit.TextID(state.text(t, "id"))
	got := must(other.Get(t.Context(), kmipkit.NewGetRequest(id)))(t)
	bytes := must(kmipkit.ObjectKeyBytes(got.Object, kmipkit.Version21))(t)
	equal(t, "the secret on the server", string([]byte(bytes)), password)

	// Another value is not seen until its version says so.
	config["value_wo"] = "another"
	c.settled(secret, state, config)
	to = c.plan(secret, state, with(config, values{"value_wo_version": 2}))
	if len(to.replaces) != 1 {
		t.Fatalf("another version replaces %v", to.replaces)
	}
	says(t, to.diagnostics, "KMIP cannot change value_wo_version")

	// Adopted, it is not replaced for the version it never had.
	adopted, diagnostics := c.adopt(secret, "name=db-password")
	none(t, diagnostics)
	c.change(secret, adopted, config)

	to = c.plan(secret, c.null(secret), with(config, values{"value_wo": ""}))
	none(t, to.diagnostics)
	_, diagnostics = c.apply(secret, c.null(secret), to, with(config, values{"value_wo": ""}))
	says(t, diagnostics, "The secret is empty")
	c.destroy(secret, state)
	if left := kms.stored(t); left != 0 {
		t.Fatalf("%d objects left", left)
	}
}

func TestObjectData(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	id := c.make(symmetric, aes("found")).text(t, "id")
	for _, config := range []values{{"id": id}, {"name": "found"}, {"name": "found", "object_type": "Symmetric Key"}} {
		found, diagnostics := c.data(config)
		none(t, diagnostics)
		for attribute, wanted := range map[string]string{"id": id, "name": "found", "object_type": "Symmetric Key",
			"state": "Active", "algorithm": "AES", "length": "256"} {
			equal(t, attribute, found.text(t, attribute), wanted)
		}
		if usage := found.text(t, "usage"); !strings.Contains(usage, "[Encrypt]") || !strings.Contains(usage, "[Decrypt]") {
			t.Fatalf("usage: %s", usage)
		}
	}
	for wanted, config := range map[string]values{
		"Give id or name":                         {"id": id, "name": "found"},
		"one of the two":                          {},
		`no object named "lost"`:                  {"name": "lost"},
		`no Public Key named "found"`:             {"name": "found", "object_type": "Public Key"},
		"The server has no Public Key " + id:      {"id": id, "object_type": "Public Key"},
		"The server has no object lost":           {"id": "lost"},
		`"A Key" is not one, written as KMIP nam`: {"name": "found", "object_type": "A Key"},
	} {
		_, diagnostics := c.data(config)
		says(t, diagnostics, wanted)
	}

	// A server which takes a name twice.
	other := kms.client(t, kms.repeats)
	must(other.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("twice")))(t)
	must(other.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("twice")))(t)
	_, diagnostics := kms.core(t, kms.repeats).data(values{"name": "twice"})
	says(t, diagnostics, `2 of object named "twice"`)
}

// A State that cannot be read is not one the server does not say: the object
// may have been revoked.
func TestStateThatCannotBeRead(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.pairs)
	state := c.make(symmetric, aes("garbled"))
	keys := c.make(pair, values{"private_key_name": "garbled-pair", "public_key_name": "garbled-public",
		"algorithm": "EC", "recommended_curve": "P-256",
		"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"}})
	public := keys.text(t, "public_key_id")
	garble := func(tags string) {
		t.Helper()
		fmt.Fprintln(kms.in, "garbles "+tags)
		if line, err := kms.out.ReadString('\n'); err != nil || line != "garbles\n" {
			t.Fatalf("%q, %v", line, err)
		}
	}
	garble("State")
	read, diagnostics := c.read(symmetric, state)
	says(t, diagnostics, "The State of the object", "cannot be read", "may have been revoked")
	_, diagnostics = c.data(values{"id": state.text(t, "id")})
	says(t, diagnostics, "The State of the object", "cannot be read", "may have been revoked")
	// Of a pair, that of the public key too.
	_, diagnostics = c.read(pair, keys)
	says(t, diagnostics, "The State of the object "+public+" cannot be read")
	garble("")
	read, diagnostics = c.read(symmetric, read)
	none(t, diagnostics)
	equal(t, "state", read.text(t, "state"), "Active")
	c.destroy(symmetric, read)
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}
	must(kms.client(t, kms.pairs).Revoke(t.Context(), kmipkit.NewRevokeRequest(kmipkit.TextID(public), reason)))(t)
	_, diagnostics = c.read(pair, keys)
	says(t, diagnostics, "The object "+public+" is Deactivated")
}

// What fails after the object is made leaves it in the state, and the
// server not reached is an error that says which.
func TestFailures(t *testing.T) {
	kms := startFake(t)
	settings := kms.settings(1)
	c := newCore(t)
	none(t, c.configure(settings))
	to := c.plan(symmetric, c.null(symmetric), aes("unreachable"))
	none(t, to.diagnostics)
	state, diagnostics := c.apply(symmetric, c.null(symmetric), to, aes("unreachable"))
	says(t, diagnostics, "The key was not made", "localhost:1")
	if !state.IsNull() {
		t.Fatalf("not made, and in the state: %s", state)
	}

	// The first server does not answer Create Key Pair.
	c = kms.core(t, kms.tls)
	config := values{"private_key_name": "a", "public_key_name": "b", "algorithm": "RSA", "length": 3072,
		"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"}}
	_, diagnostics = c.apply(pair, c.null(pair), c.plan(pair, c.null(pair), config), config)
	says(t, diagnostics, "The key pair was not made", "KMIP server: ")
}

// A server that lets nobody Deactivate over KMIP 3.0, as Utimaco ESKM 8.54.9:
// the error names the argument to try, and with it the object goes.
func TestDestroyRefusedOver30(t *testing.T) {
	kms := startFake(t)
	fmt.Fprintln(kms.in, "refuses Deactivate")
	var port int
	if _, err := fmt.Fscanf(kms.out, "refuses %d\n", &port); err != nil {
		t.Fatal(err)
	}
	c := kms.core(t, port)
	state := c.make(symmetric, aes("stuck"))
	left, diagnostics := c.apply(symmetric, state, c.plan(symmetric, state, nil), nil)
	says(t, diagnostics, "was not destroyed", "Deactivate refused (Permission Denied)", `kmip_version = "2.1"`)
	if left.IsNull() {
		t.Fatal("not destroyed, and out of the state")
	}
	kms.core(t, port, values{"kmip_version": "2.1"}).destroy(symmetric, left)

	// Over 2.1 it is not the version.
	fmt.Fprintln(kms.in, "refuses Revoke")
	if _, err := fmt.Fscanf(kms.out, "refuses %d\n", &port); err != nil {
		t.Fatal(err)
	}
	c = kms.core(t, port, values{"kmip_version": "2.1"})
	state = c.make(symmetric, aes("denied"))
	_, diagnostics = c.apply(symmetric, state, c.plan(symmetric, state, nil), nil)
	says(t, diagnostics, "Revoke refused (Permission Denied)")
	if strings.Contains(said(diagnostics), "kmip_version") {
		t.Fatal(said(diagnostics))
	}
}

// What a connection that drops in the middle leaves: a key that was made is
// said to be perhaps there, and half a pair destroyed stays in the state, with
// its private key, for the next destroy.
func TestAnswersThatAreLost(t *testing.T) {
	kms := startFake(t)
	other := kms.client(t, kms.pairs)
	named := func(name string) bool {
		found, err := other.find(t.Context(), name, 0)
		return err != nil || len(found) != 0
	}
	// Connected before the others: the server ends one handshake at a time.
	if named("lost") {
		t.Fatal("there before it is made")
	}
	made := kms.core(t, kms.until(t, kms.pairs, func() bool { return named("lost") }))
	to := made.plan(symmetric, made.null(symmetric), aes("lost"))
	none(t, to.diagnostics)
	state, diagnostics := made.apply(symmetric, made.null(symmetric), to, aes("lost"))
	says(t, diagnostics, "or its answer was lost", "terraform import", "name=NAME")
	if !state.IsNull() || !named("lost") {
		t.Fatalf("in the state: %s", state)
	}

	c := kms.core(t, kms.pairs)
	state = c.make(pair, values{"private_key_name": "half", "public_key_name": "half-public",
		"algorithm": "EC", "recommended_curve": "P-256",
		"private_key_usage": []string{"Sign"}, "public_key_usage": []string{"Verify"}})
	cut := kms.core(t, kms.until(t, kms.pairs, func() bool { return !named("half") || !named("half-public") }))
	to = cut.plan(pair, state, nil)
	_, diagnostics = cut.apply(pair, state, to, nil)
	says(t, diagnostics, "was not destroyed")
	state, diagnostics = c.read(pair, state)
	says(t, diagnostics, "The public key ")
	if state.IsNull() || !named("half") || named("half-public") {
		t.Fatalf("the public key first, and the pair in the state: %s", state)
	}
	c.destroy(pair, state)
	if named("half") {
		t.Fatal("destroyed, and still on the server")
	}
}

// factsAt are the attributes another client reads of an object that is there.
func factsAt(t *testing.T, other *server, id string, custom ...string) *facts {
	t.Helper()
	f := must(other.read(t.Context(), kmipkit.TextID(id), custom...))(t)
	if f == nil {
		t.Fatalf("no object %s", id)
	}
	return f
}
