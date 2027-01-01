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
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

func TestCommonAgilityPolicySignedByAnOlderVersion(t *testing.T) {
	for _, row := range commonRows(t, "agility_policy_signed_by_an_older_version") {
		trusted := must(agility.TrustedKeyFromPEM([]byte(commonText(row[0]))))
		policy := must(agility.PolicyFromSignedYAML(commonText(row[1]), []*agility.TrustedKey{trusted}))
		if policy.Name() != "payments" {
			t.Error(policy.Name())
		}
		policy.Close()
		trusted.Close()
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
		must(batch.Send(context.Background()))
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
	if none, err := byHand(t, on.guard.RotateIfDueSteps(version, "dek", name, nil), on.client); none != nil || err != nil {
		t.Errorf("%+v %v", none, err)
	}
	judged := false
	for _, key := range must(byHand(t, on.guard.InventorySteps(version, nil), on.client)).Keys {
		judged = judged || key.UniqueIdentifier == newer && key.Recipe == "dek"
	}
	if !judged {
		t.Error("the inventory of the guard has not the key of the recipe")
	}

	policy := must(agility.PolicyFromYAML("format: 1\nname: orders\n"))
	defer policy.Close()
	other := must(agility.NewGuard(policy, agility.ModeEnforce))
	begun, never := other.KeySteps(version, name), other.KeySteps(version, name)
	check(t, other.Close())
	if same := must(byHand(t, begun, on.client)); same != newer {
		t.Errorf("%v is not %v", same, newer)
	}
	check(t, never.Close())
	if _, err := never.Result(); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if _, err := other.KeySteps(version, name).Result(); !errors.Is(err, agility.ErrClosed) {
		t.Errorf("%v", err)
	}
}

func isKey(t *testing.T, found *agility.KeyInUse, key kmipkit.ID, created bool) {
	t.Helper()
	if found.Key != key || found.Created != created || found.Left != nil {
		t.Errorf("%+v, and the key is %v", found, key)
	}
}

func TestCommonAgilityKeyOrCreateFinds(t *testing.T) {
	const name = "go-common-finds"
	port := needServer(t).port
	on := connect(t, port)
	key := on.make("dek", name)
	isKey(t, must(on.guard.KeyOrCreate(on.ctx, on.client, "dek", name)), key, false)
	isKey(t, must(on.guard.KeyOrCreateAsync(on.ctx, on.pool(port, nil), "dek", name)), key, false)
	isKey(t, must(byHand(t, on.guard.KeyOrCreateSteps(on.client.Version(), "dek", name), on.client)), key, false)
}

func TestCommonAgilityKeyOrCreateMakes(t *testing.T) {
	const name = "go-common-makes"
	on := connect(t, needServer(t).port)
	made := must(on.guard.KeyOrCreate(on.ctx, on.client, "dek", name))
	isKey(t, made, made.Key, true)
	// By its name an Active one is found.
	if key := must(on.guard.Key(on.ctx, on.client, name)); key != made.Key {
		t.Errorf("the key is %v, and not %v", key, made.Key)
	}
	isKey(t, must(on.guard.KeyOrCreate(on.ctx, on.client, "dek", name)), made.Key, false)
}

func TestCommonAgilityKeyOrCreateSeveral(t *testing.T) {
	const name = "go-common-several"
	on := connect(t, needServer(t).forgets)
	one, two := on.make("dek", name), on.make("dek", name)
	_, err := on.guard.KeyOrCreate(on.ctx, on.client, "dek", name)
	var why *agility.Error
	if !errors.As(err, &why) || why.Kind != agility.StatusSeveral || why.Left != nil ||
		len(why.Several) != 2 || !slices.Contains(why.Several, one) || !slices.Contains(why.Several, two) {
		t.Errorf("%+v, and they are %v and %v", err, one, two)
	}
}

func TestCommonAgilityKeyOrCreateDuringAMigration(t *testing.T) {
	const name = "go-common-half"
	on := connect(t, needServer(t).port)
	waits := on.make("dek", name+agility.MigratingSuffix)
	_, err := on.guard.KeyOrCreate(on.ctx, on.client, "dek", name)
	var why *agility.Error
	if !errors.As(err, &why) || why.Kind != agility.StatusUnfinished || !why.Unfinished.Named.IsZero() ||
		!slices.Equal(why.Unfinished.Waiting, []kmipkit.ID{waits}) {
		t.Errorf("%+v, and %v waits", err, waits)
	}
	if _, err := on.guard.Key(on.ctx, on.client, name); kindOf(err) != agility.StatusNotFound {
		t.Errorf("it is found by its name: %v", err)
	}
}

func TestCommonAgilityKeyOrCreateStopped(t *testing.T) {
	const name = "go-common-stopped"
	on := connect(t, needServer(t).port)
	steps := on.guard.KeyOrCreateSteps(on.client.Version(), "dek", name)
	for made := false; !made; {
		asked := must(steps.Next())[0]
		if _, made = asked.Request.(*kmipkit.CreateRequest); asked.SendOnce != made {
			t.Errorf("%T: %v", asked.Request, asked.SendOnce)
		}
		check(t, steps.Answer(must(on.client.SendRaw(on.ctx, asked.Request, nil))))
	}
	if asked := must(steps.Next()); len(asked) != 1 {
		t.Fatalf("%d requests", len(asked))
	}
	check(t, steps.Close())
	_, err := steps.Result()
	var why *agility.Error
	if !errors.Is(err, context.Canceled) || !errors.As(err, &why) || why.Kind != agility.StatusInterrupted ||
		!why.MayRepeat || len(why.Left) != 1 || !why.Left[0].Sure || why.Left[0].Name != name || why.Left[0].Object == nil {
		t.Fatalf("%+v", err)
	}
	isKey(t, must(on.guard.KeyOrCreate(on.ctx, on.client, "dek", name)), *why.Left[0].Object, false)
}

func TestCommonAgilityKeyOrCreateAtOnce(t *testing.T) {
	const name = "go-common-at-once"
	for _, row := range commonRows(t, "agility_key_or_create_at_once") {
		port := needServer(t).port
		if row[0] == "repeats" {
			port = needServer(t).forgets
		}
		on := connect(t, port)
		both := make([]*agility.Steps[*agility.KeyInUse], 2)
		for at := range both {
			both[at] = on.guard.KeyOrCreateSteps(on.client.Version(), "dek", name)
		}
		for going := slices.Clone(both); len(going) > 0; {
			going = slices.DeleteFunc(going, func(steps *agility.Steps[*agility.KeyInUse]) bool {
				asked := must(steps.Next())
				if len(asked) == 0 {
					return true
				}
				if payload, err := on.client.SendRaw(on.ctx, asked[0].Request, nil); err != nil {
					check(t, steps.Fail(err)) // The name that the other gave first.
				} else {
					check(t, steps.Answer(payload))
				}
				return false
			})
		}
		if row[0] == "once" {
			one, other := must(both[0].Result()), must(both[1].Result())
			isKey(t, one, other.Key, one.Created)
			isKey(t, other, one.Key, !one.Created)
			continue
		}
		var failures [2]*agility.Error
		for at, steps := range both {
			if _, err := steps.Result(); !errors.As(err, &failures[at]) || failures[at].Kind != agility.StatusSeveral ||
				len(failures[at].Several) != 2 || len(failures[at].Left) != 1 || !failures[at].Left[0].Sure {
				t.Fatalf("%+v", err)
			}
		}
		one, other := *failures[0].Left[0].Object, *failures[1].Left[0].Object
		for _, why := range failures {
			if one == other || !slices.Contains(why.Several, one) || !slices.Contains(why.Several, other) {
				t.Errorf("%+v, and they made %v and %v", why, one, other)
			}
		}
	}
}

func TestCommonAgilityKeyOrCreateAfterALostAnswer(t *testing.T) {
	const name = "go-common-lost"
	for _, row := range commonRows(t, "agility_key_or_create_after_a_lost_answer") {
		port := uint16(must(strconv.Atoi(needServer(t).say(t, "script "+row[0], "script"))))
		on := connect(t, port)
		options := needServer(t).options(nil)
		options.Port = port
		options.Retry = &kmipkit.Retry{Attempts: 2, Also: []kmipkit.Operation{kmipkit.OperationCreate}}
		pool := must(kmipkit.NewAsyncPool(options, 1))
		found, err := on.guard.KeyOrCreateAsync(on.ctx, pool, "dek", name)
		pool.Close()
		var why *agility.Error
		var core *kmipkit.Error
		switch row[1] {
		case "found":
			check(t, err)
			if found.Created || len(found.Left) != 1 || found.Left[0].Sure || found.Left[0].Object != nil || found.Left[0].Name != name {
				t.Errorf("%+v", found)
			}
		case "refused":
			if errors.As(err, &why) || !errors.As(err, &core) || core.ResultReason != kmipkit.ResultReasonPermissionDenied {
				t.Errorf("%v", err)
			}
		default:
			if !errors.As(err, &why) || why.Kind != agility.StatusInterrupted || len(why.Left) != 1 {
				t.Fatalf("%v: %+v", row, err)
			}
			left, sure := why.Left[0], row[3] == "yes"
			if strconv.Itoa(int(why.During)) != row[2] || why.MayRepeat != (row[4] == "yes") || left.Sure != sure ||
				(left.Object != nil) != sure || left.Name != name || left.ObjectType != kmipkit.ObjectTypeSymmetricKey {
				t.Errorf("%v: %+v", row, why)
			}
			if !errors.As(err, &core) || !core.ConnectionFailure {
				t.Errorf("its cause is %v", why.Unwrap())
			}
		}
		if sent := needServer(t).say(t, fmt.Sprintf("sent %d Create", port), "sent"); sent != "1" {
			t.Errorf("%v: %s Creates were sent", row, sent)
		}
	}
}

func TestCommonAgilityNewKeyIsAskedForOnce(t *testing.T) {
	const name = "go-common-once"
	random := true
	ctr := must(kmipkit.CryptographicParameters{BlockCipherMode: kmipkit.BlockCipherModeCTR, RandomIV: &random}.ToItem())
	for _, row := range commonRows(t, "agility_new_key_is_asked_for_once") {
		port := uint16(must(strconv.Atoi(needServer(t).say(t, "script "+row[0], "script"))))
		on := connect(t, port)
		old := on.make("dek", name)
		options := needServer(t).options(nil)
		options.Port = port
		options.Retry = &kmipkit.Retry{Attempts: 2, Also: []kmipkit.Operation{
			kmipkit.OperationReKey, kmipkit.OperationDecrypt, kmipkit.OperationEncrypt}}
		pool := must(kmipkit.NewAsyncPool(options, 1))
		_, err := on.guard.RotateAsync(on.ctx, pool, "dek", name, nil)
		if row[1] != "ReKey" {
			check(t, err)
			kept := agility.Encrypted{UniqueIdentifier: old.Text, Data: []byte("a text"), IVCounterNonce: make([]byte, 16), CryptographicParameters: ctr}
			_, err = on.guard.ReencryptAsync(on.ctx, pool, "dek", name, kept, &agility.ReencryptOptions{CryptographicParameters: ctr,
				OldKeys: []agility.OldKey{{UniqueIdentifier: old.Text, CryptographicParameters: ctr}}})
		}
		pool.Close()
		var lost *kmipkit.Error
		if !errors.As(err, &lost) {
			t.Errorf("%v: %v", row, err)
		}
		if sent := needServer(t).say(t, fmt.Sprintf("sent %d %s", port, row[1]), "sent"); sent != "1" {
			t.Errorf("%v: %s were sent", row, sent)
		}
	}
}

func TestCommonAgilityMigrationPlanChangesNothing(t *testing.T) {
	const name = "go-common-plan"
	on := connect(t, needServer(t).pairs)
	old := on.old("signing", name)
	requests := 0
	byHand := func(fails int) *agility.MigrationPlan {
		steps := on.guard.PlanMigrationSteps(on.client.Version(), "signing", name)
		requests = 0
		for asked := must(steps.Next()); len(asked) > 0; asked = must(steps.Next()) {
			request := asked[0].Request
			switch request.(type) {
			case *kmipkit.LocateRequest, *kmipkit.GetAttributesRequest:
			default:
				t.Errorf("%T", request)
			}
			if requests++; requests == fails {
				request = &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID("nobody")}
			}
			if answer, err := on.client.SendRaw(on.ctx, request, nil); err != nil {
				check(t, steps.Fail(err))
			} else {
				check(t, steps.Answer(answer))
			}
		}
		return must(steps.Result())
	}
	plan := byHand(0)
	without := byHand(requests)
	if without.Certificates != nil || !*without.Trial || !reflect.DeepEqual(without.Replaced, plan.Replaced) {
		t.Errorf("%+v", *without)
	}
	length, none := int32(256), kmipkit.CryptographicUsageMask(0)
	ecdsa, ed25519 := kmipkit.CryptographicAlgorithmECDSA, kmipkit.CryptographicAlgorithmEd25519
	active, sign := kmipkit.StateActive, kmipkit.CryptographicUsageMaskSign
	if want := (agility.PlannedKey{UniqueIdentifier: old, Algorithm: &ecdsa, Length: &length, Usage: &sign, State: &active}); !reflect.DeepEqual(plan.Replaced, want) {
		t.Errorf("%+v", plan.Replaced)
	}
	if want := (agility.PlannedKey{Algorithm: &ed25519, Length: &length, Usage: &sign}); !reflect.DeepEqual(plan.Replacement, want) {
		t.Errorf("%+v", plan.Replacement)
	}
	if plan.ReplacedPublic == nil || plan.ReplacementPublic == nil || plan.Recipe != "signing" || plan.Name != name ||
		plan.GoesOn || plan.Certificates == nil || len(plan.Certificates) != 0 || *plan.OtherOperation != none || !*plan.Trial ||
		!strings.Contains(plan.String(), name) {
		t.Errorf("%+v", *plan)
	}
	if on.key(name) != old {
		t.Error("the plan changed the key with the name")
	}
	if must(on.migrate("signing", name)) == nil || must(on.guard.PlanMigration(on.ctx, on.client, "signing", name)) != nil {
		t.Error("there is a plan after the migration")
	}
}

func TestCommonAgilityMigrationTriesTheNewPair(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	for _, row := range commonRows(t, "agility_migration_tries_the_new_pair") {
		name := "go-common-trial-" + row[0]
		old := on.old("signing", name)
		steps := on.guard.MigrateWithSteps(on.client.Version(), "signing", name, &agility.MigrateOptions{WithoutTrial: row[0] == "off"})
		tried := 0
		var first *kmipkit.Item
		for asked := must(steps.Next()); len(asked) > 0; asked = must(steps.Next()) {
			_, signs := asked[0].Request.(*kmipkit.SignRequest)
			_, verifies := asked[0].Request.(*kmipkit.SignatureVerifyRequest)
			if signs || verifies {
				tried++
			}
			if signs && row[0] == "fails" {
				check(t, steps.Fail(errors.New("not today")))
				continue
			}
			answer := first
			if !verifies || first == nil || row[0] != "same" {
				answer = must(on.client.SendRaw(on.ctx, asked[0].Request, nil))
			}
			if verifies {
				first = answer
			}
			check(t, steps.Answer(answer))
		}
		var kinds, want []agility.RotationProblemKind
		for _, problem := range must(steps.Result()).Problems {
			kinds = append(kinds, problem.Kind)
		}
		well := row[1] == "none"
		if !well {
			want = []agility.RotationProblemKind{agility.RotationProblemKind(strings.ReplaceAll(row[1], "-", " ")), agility.ProblemNameNotMoved}
		}
		if !slices.Equal(kinds, want) || strconv.Itoa(tried) != row[2] || (on.key(name) == old) == well {
			t.Errorf("%v: %v, %d", row, kinds, tried)
		}
	}
}

func TestCommonAgilityStepThatIsSentOnce(t *testing.T) {
	const name = "go-common-sent-once"
	on := connect(t, needServer(t).port)
	on.make("dek", name)
	steps := on.guard.RotateSteps(on.client.Version(), "dek", name, nil)
	rekeys := 0
	for asked := must(steps.Next()); len(asked) > 0; asked = must(steps.Next()) {
		reads := false
		switch asked[0].Request.(type) {
		case *kmipkit.LocateRequest, *kmipkit.GetAttributesRequest:
			reads = true
		case *kmipkit.ReKeyRequest:
			rekeys++
		}
		if asked[0].SendOnce == reads {
			t.Errorf("%T: %v", asked[0].Request, asked[0].SendOnce)
		}
		check(t, steps.Answer(must(on.client.SendRaw(on.ctx, asked[0].Request, nil))))
	}
	if rekeys != 1 {
		t.Errorf("%d Re-keys", rekeys)
	}
}

func TestCommonAgilityOldKeysOfAReencryption(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	kept := on.encrypted("go-common-old-keys")
	other := on.make("dek", "go-common-another").Text
	ctr := must(kmipkit.CryptographicParameters{BlockCipherMode: kmipkit.BlockCipherModeCTR}.ToItem())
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

// centralOf is what starts a central server that gives the policy payments, of folder,
// to the program "client".
func centralOf(t *testing.T, folder string) *agility.CentralOptions {
	t.Helper()
	s := needServer(t)
	write(t, folder, version(1, "DES"))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"), []byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	return &agility.CentralOptions{
		Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"), CAFile: s.file("ca.pem"),
		Address: "127.0.0.1:0",
	}
}

func eventually(t *testing.T, happened func() bool) {
	t.Helper()
	for range 1000 {
		if happened() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("it did not happen in 10 seconds")
}

func TestCommonAgilityCentralThatLooksAtWhoComes(t *testing.T) {
	s := needServer(t)
	none, withClient, elsewhere := s.file("ca.crl"), s.file("revoked.crl"), "kms.example.com"
	for _, each := range []struct {
		say   func(*agility.CentralOptions)
		letIn bool
	}{
		{func(o *agility.CentralOptions) {
			o.CRLFile, o.ServerNames, o.AllowCommonName = none, []string{elsewhere, "client"}, true
		}, true},
		{func(o *agility.CentralOptions) { o.ServerNames = []string{"client"} }, false},
		{func(o *agility.CentralOptions) { o.ServerNames = []string{elsewhere} }, false},
		{func(o *agility.CentralOptions) { o.CRLFile = withClient }, false},
		{func(o *agility.CentralOptions) { o.CRLPEM = must(os.ReadFile(none)) }, true},
		{func(o *agility.CentralOptions) { o.CRLPEM = must(os.ReadFile(withClient)) }, false},
		{func(o *agility.CentralOptions) {
			o.CAFile, o.CAFiles, o.CRLFiles = "", []string{s.file("ca.pem")}, []string{none}
		}, true},
		{func(o *agility.CentralOptions) {
			o.CAFile, o.CAFiles, o.CRLFiles = "", []string{s.file("ca.pem")}, []string{withClient}
		}, false},
		{func(o *agility.CentralOptions) { o.MaxMessageItems = 2 }, false},
	} {
		options := centralOf(t, t.TempDir())
		each.say(options)
		central := must(agility.StartCentral(options))
		store := must(agility.NewStore(must(agility.SourceCentral(s.connection(central.Port()))), nil))
		guard, err := store.Guard(agility.ModeEnforce)
		if each.letIn {
			check(t, err)
			if serial(t, guard) != 1 {
				t.Error(serial(t, guard))
			}
			check(t, guard.Close())
		} else if kindOf(err) != agility.StatusUnavailable {
			t.Errorf("%+v: %v", options.ServerNames, err)
		}
		check(t, store.Close())
		check(t, central.Close())
	}
}

func TestCommonAgilityVendorOfTheProgram(t *testing.T) {
	connections := map[string]agility.Connection{
		"Acme KMS": {Options: &kmipkit.Options{
			Host: "kms.example.com", Vendors: []kmipkit.Vendor{{Product: "Acme KMS"}},
		}},
		"Common KMS": {
			Host: "kms.example.com", CertificateFile: "client.pem", KeyFile: "client.key",
			ProfileProduct: "Common KMS", ProfileVersion: "1.0.0",
		},
	}
	for product, connection := range connections {
		if _, err := agility.SourceCentral(connection); err == nil || !strings.Contains(err.Error(), product) {
			t.Fatalf("%s, which nobody loaded: %v", product, err)
		}
	}
	must(kmipkit.LoadVendor("../../vendors/example.yaml"))
	check(t, kmipkit.LoadProfileText("format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n"))
	for _, connection := range connections {
		check(t, must(agility.SourceCentral(connection)).Close())
	}

	check(t, kmipkit.LoadProfileText("format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\n"+
		"versions: [9.9.9]\nsource: by hand\nsettings: []\n"))
	policy := must(agility.PolicyFromYAML("format: 1\nname: orders\n"))
	defer policy.Close()
	answer := kmipkit.Structure(kmipkit.TagResponsePayload, kmipkit.Text(kmipkit.TagVendorIdentification, "acme"))
	if report := must(policy.CheckAnswer(answer, kmipkit.Version21)); report.Measured == nil || report.Measured.Product != "Cosmian KMS" {
		t.Errorf("%+v", report)
	}
}

// commonLines keeps the records that a logger is given.
type commonLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *commonLines) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(line))
	return len(line), nil
}

func TestCommonAgilityLogOfTheProgram(t *testing.T) {
	folder := t.TempDir()
	options := centralOf(t, folder)
	check(t, os.WriteFile(filepath.Join(folder, "broken.yaml"), []byte("format: 1\nname: broken\nrules: 7\n"), 0o600))
	var told commonLines
	kmipkit.EnableLogging(slog.LevelWarn, slog.New(slog.NewTextHandler(&told, nil)))
	central, err := agility.StartCentral(options)
	kmipkit.DisableLogging()
	check(t, err)
	check(t, central.Close())
	if !slices.ContainsFunc(told.lines, func(line string) bool {
		return strings.Contains(line, "level=WARN") && strings.Contains(line, "target=kmipkit::agility") &&
			strings.Contains(line, "broken.yaml")
	}) {
		t.Error(told.lines)
	}
	told.lines = nil
	check(t, must(agility.StartCentral(options)).Close())
	if len(told.lines) != 0 {
		t.Error(told.lines)
	}
}

// through is a transport of the program: another client carries its messages.
type through struct{ client *kmipkit.Client }

func (o through) Exchange(request []byte) ([]byte, error) {
	return o.client.Exchange(context.Background(), request, nil)
}

func (o through) Close() error { return o.client.Close() }

func TestCommonAgilityStoreWithAClientOfTheProgram(t *testing.T) {
	folder := t.TempDir()
	options := centralOf(t, folder)
	options.Every = 50 * time.Millisecond
	central := must(agility.StartCentral(options))
	defer central.Close()
	plain := needServer(t).options(nil)
	plain.Port = central.Port()
	var gets, asked atomic.Int32
	both := *plain
	both.Trace = func(event kmipkit.Event) {
		if event.Operation == "Get" {
			gets.Add(1)
		}
	}
	both.RequestHook = func(*kmipkit.Item) kmipkit.Verdict {
		asked.Add(1)
		return kmipkit.Send()
	}
	now := uint64(1)
	// A function that gives a client, and the options themselves.
	for _, source := range []*agility.Source{
		must(agility.SourceCentralFunc(func() (agility.Connection, error) {
			client, err := kmipkit.Connect(&both)
			return agility.Connection{Client: client}, err
		})),
		must(agility.SourceCentral(agility.Connection{Options: &both})),
	} {
		gets.Store(0)
		asked.Store(0)
		store := must(agility.NewStore(source, nil))
		guard := must(store.Guard(agility.ModeEnforce))
		if serial(t, guard) != now || gets.Load() != 1 || asked.Load() < 2 {
			t.Fatal(serial(t, guard), gets.Load(), asked.Load())
		}
		eventually(t, func() bool {
			return slices.ContainsFunc(must(central.Clients()), func(client agility.ClientReport) bool { return client.Listening })
		})
		now++
		write(t, folder, version(int(now), "DES"))
		eventually(t, func() bool { return serial(t, guard) == now })
		check(t, guard.Close())
		check(t, store.Close())
	}
	byName := func(connect func() (agility.Connection, error)) (*agility.Store, *agility.Guard, error) {
		store := must(agility.NewStore(must(agility.SourceKMIPFunc(connect, []string{"payments"})), nil))
		guard, err := store.Guard(agility.ModeEnforce)
		return store, guard, err
	}
	for _, refuses := range []bool{false, true} {
		store, guard, err := byName(func() (agility.Connection, error) {
			under := must(kmipkit.Connect(plain))
			client := must(kmipkit.ClientOver(through{under}, under.Version()))
			err := client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
				operation, _ := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagOperation).AsEnumeration()
				if refuses && operation == uint32(kmipkit.OperationGet) {
					return kmipkit.Refuse("no Get today")
				}
				return kmipkit.Send()
			})
			return agility.Connection{Client: client}, err
		})
		if refuses {
			if err == nil || !strings.Contains(err.Error(), "no Get today") {
				t.Error(err)
			}
		} else {
			check(t, err)
			if serial(t, guard) != 3 {
				t.Error(serial(t, guard))
			}
			check(t, guard.Close())
		}
		check(t, store.Close())
	}
	// To the program it is closed; and one that is closed is not taken.
	kept := must(kmipkit.Connect(plain))
	give := func() (agility.Connection, error) { return agility.Connection{Client: kept}, nil }
	store, guard, err := byName(give)
	check(t, err)
	if !kept.Closed() {
		t.Error("the client is still the program's")
	}
	check(t, kept.Close())
	must(store.Refresh())
	if serial(t, guard) != 3 {
		t.Error(serial(t, guard))
	}
	check(t, guard.Close())
	check(t, store.Close())
	store, _, err = byName(give)
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Error(err)
	}
	check(t, store.Close())
	if _, err := agility.SourceCentral(agility.Connection{Client: kept}); kindOf(err) != agility.StatusInvalidArgument {
		t.Error(err)
	}
}

func TestCommonAgilityDefaultsByName(t *testing.T) {
	ms := func(time time.Duration) string { return fmt.Sprint(time.Milliseconds()) }
	values := map[string]string{
		"every":                      ms(agility.DefaultEvery),
		"ping":                       ms(agility.DefaultPing),
		"handshakes":                 fmt.Sprint(agility.DefaultHandshakes),
		"handshakes_per_address":     fmt.Sprint(agility.DefaultHandshakesPerAddress),
		"handshake_timeout":          ms(agility.DefaultHandshakeTimeout),
		"max_connections":            fmt.Sprint(agility.DefaultMaxConnections),
		"max_connections_per_client": fmt.Sprint(agility.DefaultMaxConnectionsPerClient),
		"max_message_size":           fmt.Sprint(agility.DefaultMaxMessageSize),
		"reconnect_shortest":         ms(agility.DefaultReconnectShortest),
		"reconnect_longest":          ms(agility.DefaultReconnectLongest),
		"shortest_interval":          ms(agility.ShortestInterval),
		"clients_file":               agility.ClientsFile,
		"state_folder":               agility.StateFolder,
		"status_file":                agility.StatusFile,
	}
	rows := commonRows(t, "agility_defaults_by_name")
	if len(rows) != len(values) {
		t.Error(len(rows))
	}
	for _, row := range rows {
		if values[row[0]] != row[1] {
			t.Errorf("%v: %s", row, values[row[0]])
		}
	}
}
