package agility_test

// The common tests of crypto-agility: one for each case of
// tests/common/cases.txt, under the same name in every language
// (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// commonRows are the fields of each `data` line of the case name.
func commonRows(t *testing.T, name string) [][]string {
	t.Helper()
	list := must(os.ReadFile("../../tests/common/cases.txt"))
	_, rest, _ := strings.Cut(strings.ReplaceAll(string(list), "\r\n", "\n"), "\ncase "+name+"\n")
	block, _, _ := strings.Cut(rest, "\ncase ")
	var rows [][]string
	for _, line := range strings.Split(block, "\n") {
		if data, found := strings.CutPrefix(line, "data "); found {
			rows = append(rows, strings.Split(data, " "))
		}
	}
	if len(rows) == 0 {
		t.Fatal("no data of " + name)
	}
	return rows
}

func commonText(digits string) string { return string(must(hex.DecodeString(digits))) }

func TestCommonAgilityInventoryAsItIsNow(t *testing.T) {
	for _, row := range commonRows(t, "agility_inventory_as_it_is_now") {
		inventory := agility.Inventory{Keys: []agility.InventoryKey{{UniqueIdentifier: kmipkit.TextID("a"), Names: []string{commonText(row[0])}}}}
		csv := must(inventory.CSV())
		lines := strings.Split(strings.TrimSpace(csv), "\n")
		if len(lines) != 2 || !strings.Contains(lines[1], commonText(row[1])) {
			t.Error(csv)
		}
	}
}

func TestCommonAgilityStatusThatNeedsAPerson(t *testing.T) {
	for _, row := range commonRows(t, "agility_status_that_needs_a_person") {
		status, err := agility.CentralStatusOf(commonText(row[1]))
		if row[0] == "refused" {
			if err == nil {
				t.Errorf("%v: it was read", row)
			}
		} else if err != nil || fmt.Sprint(status.HasTrouble) != row[0] {
			t.Errorf("%v: %+v %v", row, status, err)
		}
	}
}

func TestCommonAgilityEmptyListOfSigners(t *testing.T) {
	folder, none := t.TempDir(), []*agility.TrustedKey{}
	check(t, os.WriteFile(filepath.Join(folder, "orders.yaml"), []byte("format: 1\nname: orders\n"), 0o600))
	_, ofStore := agility.NewStore(must(agility.SourceFolder(folder)), &agility.StoreOptions{SignedBy: none})
	_, ofCentral := agility.StartCentral(&agility.CentralOptions{
		Folder: folder, CertificateFile: "server.pem", KeyFile: "server.key", CAFile: "ca.pem", SignedBy: none,
	})
	_, ofValidate := agility.Validate(folder, "", none, "")
	for what, err := range map[string]error{"the store": ofStore, "the server": ofCentral, "validate": ofValidate} {
		if kindOf(err) != agility.StatusInvalidArgument || !strings.Contains(err.Error(), "is empty") {
			t.Errorf("%s: %v", what, err)
		}
	}

	store := must(agility.NewStore(must(agility.SourceFolder(folder)), nil))
	defer store.Close()
	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	policies := must(guard.Policies())
	if len(policies) != 1 || policies[0].Name() != "orders" {
		t.Errorf("policies %v", policies)
	}
}

func TestCommonAgilityValuesOfARule(t *testing.T) {
	for _, row := range commonRows(t, "agility_values_of_a_rule") {
		policy, err := agility.PolicyFromYAML(commonText(row[1]))
		if row[0] == "taken" && err == nil {
			policy.Close()
		} else if row[0] == "taken" || kindOf(err) != agility.StatusInvalidPolicy {
			t.Errorf("%v: %v", row, err)
		}
	}
}

func TestCommonAgilityIntervalOfARecipe(t *testing.T) {
	for _, row := range commonRows(t, "agility_interval_of_a_recipe") {
		policy := must(agility.PolicyFromYAML(strings.Replace(recipes, "90 days", row[0]+" days", 1)))
		defer policy.Close()
		if recipe := must(policy.Recipe("dek")); fmt.Sprint(int64(recipe.RotateEvery.Seconds())) != row[1] {
			t.Errorf("%v: %v", row, recipe.RotateEvery)
		}
	}
}

func TestCommonAgilityInventoryEndsInTime(t *testing.T) {
	s := needServer(t)
	on := connect(t, s.another(t, "endless"))
	options := &agility.InventoryOptions{TimeLimit: 100 * time.Millisecond}
	_, without := agility.ReadInventory(on.ctx, on.client, options)
	_, ofGuard := on.guard.Inventory(on.ctx, on.client, options)
	_, ofCertificates := agility.Certificates(on.ctx, on.client, 0, options)
	for what, err := range map[string]error{"without policies": without, "of a guard": ofGuard, "certificates": ofCertificates} {
		if kindOf(err) != agility.Status(kmipkit.StatusInvalidResponse) || !strings.Contains(err.Error(), "the time limit of 100ms") {
			t.Errorf("%s: %v", what, err)
		}
	}
	on = connect(t, s.port)
	for _, limit := range []time.Duration{0, -1} {
		if inventory := must(on.guard.Inventory(on.ctx, on.client, &agility.InventoryOptions{TimeLimit: limit})); !inventory.Complete {
			t.Errorf("a limit of %d: not complete", limit)
		}
	}
}

func TestCommonAgilityPageOfSizeZero(t *testing.T) {
	on := connect(t, needServer(t).port)
	made := on.make("dek", "go-page-zero")
	inventory := must(on.guard.Inventory(on.ctx, on.client, &agility.InventoryOptions{PageSize: 0}))
	for _, key := range inventory.Keys {
		if key.UniqueIdentifier == made {
			return
		}
	}
	t.Errorf("%s is not among %d keys", made, len(inventory.Keys))
}

func TestCommonAgilityLaterRequestRefused(t *testing.T) {
	on := connect(t, needServer(t).port)
	made := on.make("dek", "go-common-refused")
	for _, every := range []bool{false, true} {
		check(t, on.client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
			asked, _ := message.Find(kmipkit.TagOperation).AsEnumeration()
			if every || asked == uint32(kmipkit.OperationReKey) {
				return kmipkit.Refuse("not now")
			}
			return kmipkit.Send()
		}))
		_, err := on.guard.Rotate(on.ctx, on.client, "dek", "go-common-refused", nil)
		var failed *kmipkit.Error
		if !errors.As(err, &failed) || failed.Kind != kmipkit.StatusRefused ||
			!strings.Contains(failed.Error(), "not now") || failed.NothingWasSent != every {
			t.Errorf("every request refused: %v: %v", every, err)
		}
	}
	check(t, on.client.SetRequestHook(on.guard.Decide))
	if key := must(on.guard.Key(on.ctx, on.client, "go-common-refused")); key != made {
		t.Errorf("%s, and not %s", key, made)
	}
}

func TestCommonAgilitySerialsOfEachKey(t *testing.T) {
	folder, serials := t.TempDir(), filepath.Join(t.TempDir(), "serials.json")
	signs, trusts := map[string]*agility.SigningKey{}, map[string]*agility.TrustedKey{}
	for _, name := range []string{"one", "two"} {
		private, public := keyPair(t)
		signs[name], trusts[name] = must(agility.SigningKeyFromPEM(private)), must(agility.TrustedKeyFromPEM(public))
		defer signs[name].Close()
		defer trusts[name].Close()
	}
	taken := func(trusted, signer, serial string) bool {
		signed := must(signs[signer].Sign("format: 1\nname: orders\nserial: " + serial + "\n"))
		check(t, os.WriteFile(filepath.Join(folder, "orders.yaml"), []byte(signed), 0o600))
		signedBy := []*agility.TrustedKey{trusts["two"]}
		if trusted == "both" {
			signedBy = append(signedBy, trusts["one"])
		}
		store := must(agility.NewStore(must(agility.SourceFolder(folder)),
			&agility.StoreOptions{SignedBy: signedBy, RememberSerials: serials}))
		defer store.Close()
		guard, err := store.Guard(agility.ModeEnforce)
		if err != nil {
			if !strings.Contains(err.Error(), "older than the version") {
				t.Error(err)
			}
			return false
		}
		check(t, guard.Close())
		return true
	}
	if !taken("both", "two", "2") || !taken("both", "one", "9") {
		t.Fatal("the first two are not taken")
	}
	for _, row := range commonRows(t, "agility_serials_of_each_key") {
		if taken(row[0], row[1], row[2]) != (row[3] == "taken") {
			t.Error(row)
		}
	}
}

func TestCommonAgilityOldKeysOfAReencryption(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	kept := on.encrypted("go-common-old-keys")
	other := on.make("dek", "go-common-another").Text
	ctr := kmipkit.CryptographicParameters{BlockCipherMode: kmipkit.BlockCipherModeCTR}.Item()
	lists := map[string][]agility.OldKey{
		"its":   {{UniqueIdentifier: kept.UniqueIdentifier, CryptographicParameters: gcm()}},
		"other": {{UniqueIdentifier: other, CryptographicParameters: gcm()}},
	}
	for _, row := range commonRows(t, "agility_old_keys_of_a_reencryption") {
		data := kept
		if row[0] == "other" {
			data.UniqueIdentifier = other
		}
		if row[1] == "ctr" {
			data.CryptographicParameters, data.AuthenticatedEncryptionTag = ctr, nil
		} else if row[1] == "cut" {
			data.AuthenticatedEncryptionTag = data.AuthenticatedEncryptionTag[:12]
		}
		moved, err := on.reencrypt("go-common-old-keys", data,
			&agility.ReencryptOptions{CryptographicParameters: gcm(), OldKeys: lists[row[2]]})
		if row[3] == "done" && (err != nil || moved == nil) ||
			row[3] == "refused" && kindOf(err) != agility.StatusRefused {
			t.Errorf("%v: %v", row, err)
		}
	}
}
