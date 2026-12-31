//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of destroying an object and all trace of
// it: a plan, and a purge that does what it says.

// purger is what plans and purges: a client, a pool and an asynchronous pool.
type purger interface {
	PlanPurge(ctx context.Context, id kmipkit.ID, reason kmipkit.ItemSource, options *kmipkit.CallOptions) (*kmipkit.PurgePlan, error)
	Purge(ctx context.Context, plan *kmipkit.PurgePlan, options *kmipkit.CallOptions) (*kmipkit.Purged, error)
}

// purging is a key named purged, Active, on a server of its own, and what purges it.
type purging struct {
	purger
	client *kmipkit.Client
	key    kmipkit.ID
}

func (p purging) plan(t *testing.T) *kmipkit.PurgePlan {
	t.Helper()
	return must(p.PlanPurge(t.Context(), p.key, nil, nil))
}

// state is looked at with a plan, which changes nothing.
func (p purging) state(t *testing.T) kmipkit.State {
	t.Helper()
	return must(p.client.PlanPurge(t.Context(), p.key, nil, nil)).State
}

func (s *testServer) purgings(t *testing.T, script string) []purging {
	t.Helper()
	var all []purging
	for way := range 3 {
		options := s.scripted(t, script)
		options.Version = kmipkit.Version30
		client := s.connect(t, options)
		key := must(client.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("purged"))).UniqueIdentifier
		must(client.Activate(t.Context(), new(kmipkit.ActivateRequest).WithUniqueIdentifier(key)))
		one := purging{client, client, key}
		switch way {
		case 1:
			pool := must(kmipkit.NewPool(options, 1))
			t.Cleanup(func() { _ = pool.Close() })
			one.purger = pool
		case 2:
			pool := must(kmipkit.NewAsyncPool(options, 1))
			t.Cleanup(func() { _ = pool.Close() })
			one.purger = pool
		}
		all = append(all, one)
	}
	return all
}

func saidOf(steps []kmipkit.Done) string {
	var done []string
	for _, one := range steps {
		sure := map[bool]string{true: "yes", false: "no"}[one.Sure]
		done = append(done, fmt.Sprintf("%d:%s", one.Operation, sure))
	}
	return strings.Join(done, ",")
}

func numbersOf(steps []kmipkit.Operation) string {
	var all []string
	for _, step := range steps {
		all = append(all, strconv.Itoa(int(step)))
	}
	return strings.Join(all, ",")
}

func TestCommonPurgeDoesWhatThePlanSays(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "purge_does_what_the_plan_says") {
		for _, of := range s.purgings(t, row[0]) {
			plan := of.plan(t)
			expect(t, plan.KMIPVersion == "3.0" && plan.State == kmipkit.StateActive, plan.String())
			expect(t, len(plan.Names) == 1 && plan.Names[0] == "purged", fmt.Sprint(plan.Names))
			expect(t, strings.Contains(plan.String(), of.key.Text), plan.String())
			expect(t, numbersOf(plan.Steps) == row[1], fmt.Sprint(plan.Steps))
			expect(t, of.state(t) == kmipkit.StateActive, "a plan changes nothing")
			purged := must(of.Purge(t.Context(), plan, nil))
			expect(t, purged.Confirmed && purged.UniqueIdentifier == of.key, fmt.Sprintf("%+v", purged))
			var done []kmipkit.Operation
			for _, one := range purged.Done {
				done = append(done, one.Operation)
				expect(t, one.Sure && *one.Object == of.key, fmt.Sprintf("%+v", one))
			}
			expect(t, numbersOf(done) == row[1], fmt.Sprint(done))
			_, err := of.PlanPurge(t.Context(), of.key, nil, nil)
			expect(t, errors.Is(err, kmipkit.StatusServer), fmt.Sprint(err))
		}
	}
}

func TestCommonPurgeRefusesAChangedObject(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "purge_refuses_a_changed_object") {
		for _, of := range s.purgings(t, row[0]) {
			plan := of.plan(t)
			must(of.client.Deactivate(t.Context(), new(kmipkit.DeactivateRequest).WithUniqueIdentifier(of.key)))
			_, err := of.Purge(t.Context(), plan, nil)
			expect(t, errors.Is(err, kmipkit.StatusPlanChanged), fmt.Sprint(err))
			expect(t, of.state(t) == kmipkit.StateDeactivated, "it was not touched")
			plan = of.plan(t)
			expect(t, numbersOf(plan.Steps) == row[1], fmt.Sprint(plan.Steps))
			expect(t, must(of.Purge(t.Context(), plan, nil)).Confirmed, "confirmed")
			_, err = of.Purge(t.Context(), plan, nil)
			expect(t, errors.Is(err, kmipkit.StatusPlanChanged), fmt.Sprint(err))
		}
	}
}

func TestCommonPurgeOfAKeyWithANewNameRefused(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "purge_of_a_key_with_a_new_name_refused") {
		for _, of := range s.purgings(t, row[0]) {
			plan := of.plan(t)
			name := new(kmipkit.ObjectName).WithValue("in-use-again").WithNameType(kmipkit.NameTypeUninterpretedTextString)
			must(of.client.AddAttribute(t.Context(),
				new(kmipkit.AddAttributeRequest).WithUniqueIdentifier(of.key).WithNewAttribute(name)))
			_, err := of.Purge(t.Context(), plan, nil)
			expect(t, errors.Is(err, kmipkit.StatusPlanChanged) && strings.Contains(err.Error(), "in-use-again"), fmt.Sprint(err))
			expect(t, of.state(t) == kmipkit.StateActive, "it was not touched")
		}
	}
}

func TestCommonPurgeSaysWhatWasDone(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "purge_says_what_was_done") {
		for _, of := range s.purgings(t, row[0]) {
			_, err := of.Purge(t.Context(), of.plan(t), nil)
			var failed *kmipkit.Error
			if !errors.As(err, &failed) || failed.Values == nil {
				t.Fatalf("%v: %v", row, err)
			}
			values := failed.Values
			expect(t, values.Interrupted && !values.MayRepeat && len(values.Left) == 0, fmt.Sprintf("%+v", values))
			expect(t, strconv.Itoa(int(values.During)) == row[1], fmt.Sprint(values.During))
			said := saidOf(values.Done)
			if said == "" {
				said = "-"
			}
			expect(t, said == row[2], fmt.Sprint(row, said))
			begins := strings.HasPrefix(values.Step, "the object is destroyed; its record stays")
			expect(t, begins == strings.Contains(row[0], "Obliterate:Refuses"), values.Step)
		}
	}
}

func TestCommonPurgeCancelledSaysWhatWasDone(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "purge_cancelled_says_what_was_done") {
		for _, of := range s.purgings(t, row[0]) {
			if _, asynchronous := of.purger.(*kmipkit.AsyncPool); !asynchronous {
				continue
			}
			plan := of.plan(t)
			ctx, cancel := context.WithCancel(t.Context())
			ended := make(chan error, 1)
			go func() {
				_, err := of.Purge(ctx, plan, nil)
				ended <- err
			}()
			for left := 1000; of.state(t) != kmipkit.StateDestroyed && left > 0; left-- {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			err := <-ended
			var failed *kmipkit.Error
			if !errors.Is(err, context.Canceled) || !errors.As(err, &failed) || failed.Values == nil {
				t.Fatal(err)
			}
			expect(t, saidOf(failed.Values.Done) == row[1], fmt.Sprintf("%+v", failed.Values))
			expect(t, !strings.Contains(err.Error(), "before it was sent"), err.Error())
			left := of.plan(t)
			expect(t, left.State == kmipkit.StateDestroyed && numbersOf(left.Steps) == row[2], left.String())
		}
	}
}

func TestCommonPurgeRefusedByAnOlderVersion(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Version = kmipkit.Version21
	pool := must(kmipkit.NewPool(options, 1))
	defer pool.Close()
	async := must(kmipkit.NewAsyncPool(options, 1))
	defer async.Close()
	for _, by := range []purger{s.connect(t, options), pool, async} {
		_, err := by.PlanPurge(t.Context(), kmipkit.TextID("none"), nil, nil)
		var failed *kmipkit.Error
		if !errors.As(err, &failed) {
			t.Fatal(err)
		}
		expect(t, failed.Kind == kmipkit.StatusInvalidRequest && failed.NothingWasSent, err.Error())
		expect(t, strings.Contains(err.Error(), "Obliterate"), err.Error())
		expect(t, strings.Contains(failed.Hint, "`Client.Retire`"), failed.Hint)
	}
}

func TestAPurgeNeedsAPlan(t *testing.T) {
	s := needServer(t)
	for _, of := range s.purgings(t, "3.0") {
		for _, plan := range []*kmipkit.PurgePlan{nil, {}} {
			_, err := of.Purge(t.Context(), plan, nil)
			expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
		}
		reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise}
		plan := must(of.PlanPurge(t.Context(), of.key, reason, nil))
		expect(t, plan.Steps[0] == kmipkit.OperationRevoke, fmt.Sprint(plan.Steps))
		expect(t, must(of.Purge(t.Context(), plan, nil)).Confirmed, "confirmed")
	}
}
