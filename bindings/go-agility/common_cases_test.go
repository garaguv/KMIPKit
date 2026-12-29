package agility_test

// The common tests of crypto-agility: one for each case of
// tests/common/cases.txt, under the same name in every language
// (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

func TestCommonAgilityReportsAsJson(t *testing.T) {
	read := func(text string) (value any) {
		check(t, json.Unmarshal([]byte(text), &value))
		return value
	}
	for _, row := range commonRows(t, "agility_reports_as_json") {
		version := kmipkit.Version30
		if row[0] == "2.1" {
			version = kmipkit.Version21
		}
		policy := must(agility.PolicyFromYAML(commonText(row[1])))
		answer := must(kmipkit.Decode(kmipkit.EncodingTTLV, []byte(commonText(row[2]))))
		report := must(policy.CheckAnswer(answer, version))
		check(t, policy.Close())
		if !reflect.DeepEqual(read(report.JSON), read(commonText(row[3]))) {
			t.Error(report.JSON)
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

// byHand does the task to its end with client.
func byHand[T any](t *testing.T, steps *agility.Steps[T], client *kmipkit.Client) (T, error) {
	t.Helper()
	for {
		asked := must(steps.Next())
		if len(asked) == 0 {
			return steps.Result()
		}
		if len(asked) == 1 {
			payload, err := client.SendRaw(context.Background(), asked[0].Request, nil)
			if err != nil {
				check(t, steps.Fail(err)) // The server may have to refuse it.
			} else {
				check(t, steps.Answer(payload))
			}
			continue
		}
		batch, responses := client.NewBatch(), make([]kmipkit.Response, len(asked))
		for index, step := range asked {
			responses[index] = &kmipkit.EncryptResponse{}
			if _, is := step.Request.(*kmipkit.DecryptRequest); is {
				responses[index] = &kmipkit.DecryptResponse{}
			}
			receipt := must(batch.Add(step.Request, responses[index]))
			if step.Ephemeral {
				check(t, batch.Ephemeral(receipt))
			}
		}
		must(client.SendBatch(context.Background(), batch))
		for _, response := range responses {
			check(t, steps.AnswerWith(response))
		}
	}
}

func TestCommonAgilityTaskARequestAtATime(t *testing.T) {
	const name = "go-common-steps"
	on := connect(t, needServer(t).pairs)
	version := on.client.Version()
	kept := on.encrypted(name)
	steps := on.guard.RotateSteps(version, "dek", name, nil)
	if err := steps.Answer(gcm()); kindOf(err) != agility.StatusInvalidArgument {
		t.Errorf("an answer to nothing: %v", err)
	}
	first := must(steps.Next())
	if _, err := steps.Next(); kindOf(err) != agility.StatusInvalidArgument {
		t.Errorf("no answer: %v", err)
	}
	if _, err := steps.Result(); kindOf(err) != agility.StatusInvalidArgument {
		t.Errorf("not ended: %v", err)
	}
	check(t, steps.Answer(must(on.client.SendRaw(context.Background(), first[0].Request, nil))))
	rotated := must(byHand(t, steps, on.client))
	newer := must(on.guard.Key(context.Background(), on.client, name))
	if len(rotated.Problems) != 0 || rotated.Created.UniqueIdentifier != newer || newer.Text == kept.UniqueIdentifier {
		t.Errorf("%+v, and the key is %v", rotated, newer)
	}

	again := must(byHand(t, on.guard.ReencryptSteps(version, "dek", name, kept,
		&agility.ReencryptOptions{CryptographicParameters: gcm()}), on.client))
	if again.UniqueIdentifier != newer.Text || len(again.Data) != len(kept.Data) {
		t.Errorf("%+v", again)
	}

	listing := agility.ReadInventorySteps(version, nil)
	for {
		asked := must(listing.Next())
		if _, is := asked[0].Request.(*kmipkit.GetAttributesRequest); is {
			break
		}
		check(t, listing.Answer(must(on.client.SendRaw(context.Background(), asked[0].Request, nil))))
	}
	check(t, listing.Fail(errors.New("not today")))
	listed, without := must(byHand(t, listing, on.client)), 0
	for _, key := range listed.Keys {
		if key.Failure != "" {
			without++
			if key.Failure != "not today" {
				t.Error(key.Failure)
			}
		}
	}
	if !listed.Complete || without != 1 {
		t.Errorf("%d keys without an answer: %+v", without, listed)
	}

	failed := on.guard.RotateSteps(version, "dek", name, nil)
	must(failed.Next())
	why := errors.New("not today")
	check(t, failed.Fail(why))
	if left := must(failed.Next()); len(left) != 0 {
		t.Errorf("%+v", left)
	}
	if _, err := failed.Result(); err != why {
		t.Errorf("%v", err)
	}

	closed := on.guard.RotateSteps(version, "dek", name, nil)
	must(closed.Next())
	check(t, closed.Close())
	if left := must(closed.Next()); len(left) != 0 {
		t.Errorf("%+v", left)
	}
	if _, err := closed.Result(); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if same := must(on.guard.Key(context.Background(), on.client, name)); same != newer {
		t.Errorf("%v is not %v", same, newer)
	}

	// What needs no guard, and what a task gives when there is nothing to do.
	if keys := must(byHand(t, agility.ReadInventorySteps(version, nil), on.client)); !keys.Complete {
		t.Errorf("%+v", keys)
	}
	if none := must(byHand(t, agility.CertificatesSteps(version, 0, nil), on.client)); !none.Complete {
		t.Errorf("%+v", none)
	}
	if none, err := byHand(t, on.guard.MigrateSteps(version, "dek", name), on.client); none != nil || err != nil {
		t.Errorf("%+v %v", none, err)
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
