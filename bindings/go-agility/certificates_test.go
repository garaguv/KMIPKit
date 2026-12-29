package agility_test

// The certificates of a server and their renewal, with the client of the
// core's module and no guard, against a server that is an authority.

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const month = 30 * 24 * time.Hour

func authority(t *testing.T, hook kmipkit.RequestHook) *kmipkit.Client {
	t.Helper()
	s := needServer(t)
	options := s.options(hook)
	options.Port = s.certificates(t)
	client := must(kmipkit.Connect(options))
	t.Cleanup(func() { client.Close() })
	return client
}

func named(t *testing.T, client *kmipkit.Client, name string) agility.InventoryCertificate {
	t.Helper()
	for _, one := range must(agility.Certificates(context.Background(), client, month, nil)).Certificates {
		if reflect.DeepEqual(one.Names, []string{name}) {
			return one
		}
	}
	t.Fatalf("no certificate %s", name)
	return agility.InventoryCertificate{}
}

func TestTheListSaysWhichExpire(t *testing.T) {
	client := authority(t, nil)
	found := must(agility.Certificates(context.Background(), client, month, &agility.InventoryOptions{PageSize: 1}))
	if !found.Complete || len(found.Certificates) != 3 {
		t.Fatalf("%+v", found)
	}
	web := named(t, client, "web")
	if web.Expiring == nil || !*web.Expiring || web.Subject != "CN=web.example.com, O=Example" ||
		web.Issuer != "CN=Fake authority" || web.SerialNumber != "1234" || !active(web.State) ||
		web.PublicKey.IsZero() || !web.ReplacedBy.IsZero() || web.Failure != "" {
		t.Errorf("web: %+v", web)
	}
	left := time.Until(*web.NotAfter)
	if left < 9*24*time.Hour || left > 11*24*time.Hour || web.NotBefore.After(time.Now()) {
		t.Errorf("web: from %v to %v", web.NotBefore, web.NotAfter)
	}
	shop := named(t, client, "shop")
	if shop.Expiring == nil || *shop.Expiring ||
		!reflect.DeepEqual(shop.AlternativeNames, []string{"DNS:shop.example.com", "DNS:www.shop.example.com"}) {
		t.Errorf("shop: %+v", shop)
	}
	if broken := named(t, client, "broken"); broken.Expiring != nil || broken.NotAfter != nil || broken.Failure == "" {
		t.Errorf("broken: %+v", broken)
	}
	if _, err := agility.Certificates(context.Background(), client, -month, nil); !is(err, agility.StatusInvalidArgument) {
		t.Errorf("a negative time: %v", err)
	}
}

func TestTheCBOMHasThemAndNeedsNoPolicy(t *testing.T) {
	ctx, client := context.Background(), authority(t, nil)
	web := named(t, client, "web")
	if web.SignatureAlgorithm != "ecdsa-with-SHA256" || web.KeyAlgorithm != "EC" || web.KeyLength == nil || *web.KeyLength != 256 {
		t.Errorf("web: %+v", web)
	}
	keys := must(agility.ReadInventory(ctx, client, &agility.InventoryOptions{PageSize: 1}))
	if !keys.Complete || len(keys.Keys) != 2 {
		t.Fatalf("%+v", keys)
	}
	// Written and read again it is the same: what was not asked stays so.
	var again agility.Inventory
	if err := json.Unmarshal(must(json.Marshal(keys)), &again); err != nil || !reflect.DeepEqual(again.Keys, keys.Keys) {
		t.Errorf("read again: %v %+v", err, again.Keys)
	}
	for _, key := range keys.Keys {
		if key.MadeUnder != agility.MadeUnderNotAsked || key.Today != (agility.RulesToday{Rules: agility.RulesNotAsked}) ||
			key.Due != nil || key.Recipe != "" || len(key.Policies) != 0 || key.Failure != "" || !active(key.State) {
			t.Errorf("%+v", key)
		}
	}
	if csv := must(keys.CSV()); !strings.Contains(csv, ",web-key,Active,,256,unknown,,,,,,") {
		t.Errorf("%s", csv)
	}
	alone := must(keys.CBOM())
	if strings.Contains(alone, "kmipkit:rules-today") || strings.Contains(alone, `"certificate"`) {
		t.Errorf("%s", alone)
	}
	cbom := must(keys.CBOMWith(must(agility.Certificates(ctx, client, 0, nil))))
	for _, expected := range []string{"CN=web.example.com, O=Example", `"subjectPublicKeyRef": "key:` + web.PublicKey.Text + `"`} {
		if !strings.Contains(cbom, expected) {
			t.Errorf("no %s in %s", expected, cbom)
		}
	}
	// Those there are now, and not those that were read.
	found := must(agility.Certificates(ctx, client, 0, nil))
	if again := must(keys.CBOMWith(&agility.CertificateInventory{Certificates: found.Certificates, Complete: true})); again != cbom {
		t.Errorf("%s\nis not\n%s", again, cbom)
	}
	if none := must(keys.CBOMWith(&agility.CertificateInventory{Complete: true})); none != alone {
		t.Errorf("%s\nis not\n%s", none, alone)
	}
	if _, err := keys.CBOMWith(nil); !is(err, agility.StatusInvalidArgument) {
		t.Errorf("no certificates: %v", err)
	}
	if _, err := agility.ReadInventory(ctx, nil, nil); !is(err, agility.StatusInvalidArgument) {
		t.Errorf("no client: %v", err)
	}
}

func is(err error, status agility.Status) bool {
	var failure *agility.Error
	return errors.As(err, &failure) && failure.Kind == status
}

func TestTheSameKeyAndANewOne(t *testing.T) {
	ctx, client := context.Background(), authority(t, nil)
	old := named(t, client, "web").UniqueIdentifier
	renewed := must(agility.RenewCertificate(ctx, client, old, nil))
	id := renewed.Created.UniqueIdentifier
	if len(renewed.Problems) != 0 || !reflect.DeepEqual(renewed.Created.Names, []string{"web"}) ||
		renewed.Replaced.UniqueIdentifier != old || !active(renewed.Replaced.State) || renewed.Replaced.ReplacedBy != id {
		t.Fatalf("%+v", renewed)
	}
	if again := must(byHand(t, agility.RenewCertificateSteps(client.Version(), old, nil), client)); again.Created.UniqueIdentifier != id {
		t.Errorf("renewed a request at a time: %+v", again)
	}
	if again := must(agility.RenewCertificate(ctx, client, old, nil)); again.Created.UniqueIdentifier != id {
		t.Fatalf("%+v", again)
	}

	pair := kmipkit.CreateKeyPairResponse{}
	check(t, client.Send(ctx, &kmipkit.CreateKeyPairRequest{CommonAttributes: kmipkit.NewAttributes().Add(
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmEC)),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256))}, &pair))
	key, hour := pair.PublicKeyUniqueIdentifier, time.Hour
	// Without the O of the old one: it does not take the name.
	wrong := must(agility.RenewCertificate(ctx, client, id, &agility.RenewOptions{
		PublicKey: key, Offset: &hour,
		Attributes: []*kmipkit.Item{kmipkit.Text(kmipkit.TagCertificateSubjectCN, "web.example.com")},
	}))
	if len(wrong.Problems) == 0 || wrong.Problems[0].Kind != agility.ProblemNotAsReplaced ||
		wrong.Created.PublicKey != key || !reflect.DeepEqual(wrong.Created.Names, []string{"web" + agility.RenewingSuffix}) ||
		!reflect.DeepEqual(wrong.Replaced.Names, []string{"web"}) {
		t.Fatalf("%+v", wrong)
	}

	// Out of use, it replaces nothing: the old one warns again.
	must(client.Revoke(ctx, &kmipkit.RevokeRequest{
		UniqueIdentifier: id,
		RevocationReason: kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}.Item(),
	}))
	for _, one := range must(agility.Certificates(ctx, client, month, nil)).Certificates {
		if one.UniqueIdentifier == old && (one.Expiring == nil || !*one.Expiring) {
			t.Errorf("%+v", one)
		}
	}
	if _, err := agility.RenewCertificate(ctx, client, old, nil); !is(err, agility.StatusRefused) {
		t.Errorf("replaced by one out of use: %v", err)
	}
}

func TestWhatCannotBeRenewed(t *testing.T) {
	ctx, client := context.Background(), authority(t, nil)
	if _, err := agility.RenewCertificate(ctx, client, named(t, client, "broken").UniqueIdentifier, nil); !is(err, agility.StatusNotKnown) {
		t.Errorf("broken: %v", err)
	}
	web, before := named(t, client, "web").UniqueIdentifier, -time.Second
	if _, err := agility.RenewCertificate(ctx, client, web, &agility.RenewOptions{CertificateRequest: []byte{1, 2, 3}}); !is(err, agility.StatusRefused) {
		t.Errorf("no request: %v", err)
	}
	if _, err := agility.RenewCertificate(ctx, client, web, &agility.RenewOptions{Offset: &before}); !is(err, agility.StatusInvalidArgument) {
		t.Errorf("a negative offset: %v", err)
	}
	var core *kmipkit.Error
	if _, err := agility.RenewCertificate(ctx, client, kmipkit.TextID("no such one"), nil); !errors.As(err, &core) {
		t.Errorf("no such one: %v", err)
	}
}

func TestAContextThatEndsAfterTheReCertifyLosesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := authority(t, func(message *kmipkit.Item) kmipkit.Verdict {
		if ctx.Err() == nil && message.Find(kmipkit.TagOperation).Number == int64(kmipkit.OperationReCertify) {
			defer cancel()
		}
		return kmipkit.Send()
	})
	old := named(t, client, "web").UniqueIdentifier
	renewed, err := agility.RenewCertificate(ctx, client, old, nil)
	if err != nil {
		// The Re-certify itself may have been stopped, or not.
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	} else if !hasProblem(renewed, agility.ProblemUnread) {
		t.Fatalf("%+v", renewed)
	}
	// Called again, it goes on with the one that was made.
	again := must(agility.RenewCertificate(context.Background(), client, old, nil))
	if len(again.Problems) != 0 || (renewed != nil && again.Created.UniqueIdentifier != renewed.Created.UniqueIdentifier) {
		t.Fatalf("%+v", again)
	}
}

// It asks for nothing more: it has one problem, and not one for each thing not read.
func TestAContextThatEndsWhileTheNewCertificateIsReadIsOneProblem(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	made := false
	client := authority(t, func(message *kmipkit.Item) kmipkit.Verdict {
		operation := message.Find(kmipkit.TagOperation).Number
		made = made || operation == int64(kmipkit.OperationReCertify)
		if made && operation == int64(kmipkit.OperationGetAttributes) {
			cancel()
		}
		return kmipkit.Send()
	})
	old := named(t, client, "web").UniqueIdentifier
	if renewed := must(agility.RenewCertificate(ctx, client, old, nil)); len(renewed.Problems) != 1 {
		t.Fatalf("%+v", renewed.Problems)
	}
}

func hasProblem(renewed *agility.Renewed, kind agility.RotationProblemKind) bool {
	for _, problem := range renewed.Problems {
		if problem.Kind == kind {
			return true
		}
	}
	return false
}
