package agility

// #include "kmipkit_agility.h"
import "C"

import (
	"context"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A task a request at a time, which the program sends (docs/agility.md, "A task a
// request at a time").

// Step is a request of a task, for the program to send.
type Step struct {
	_ struct{}

	// Request may have a plaintext: do not log it. It is wiped once its answer
	// was given.
	Request kmipkit.Request
	// Ephemeral is whether its batch item says Ephemeral (Batch.Ephemeral), so
	// that the server does not return the data.
	Ephemeral bool
	// SendOnce is whether not to send it again if its answer is lost: every one
	// that is not a read. From 2.0.0 on.
	SendOnce bool
}

// Steps is a task that asks for its requests, and sends none: the library says
// each one and what the answers mean, and the program sends it as it wants, with a
// client, in a queue of its own, or the next one tomorrow. Guard.RotateSteps and
// the others with that ending begin one, with what they are given as it is then: if
// something is wrong in it, Next gives none, and Result says it. From 1.6.0 on.
//
// Until Next gives none: send what it gave, and give its answer (Answer), or why
// there is none (Fail). Then Result is what the task gives. One goroutine at a time
// uses it.
//
// Give it every failure: once the server made a key it does not end the task, and
// the new key is told. One that is not run to its end has to be closed, also if Next
// was not called: a goroutine waits in it.
type Steps[T any] struct {
	hand   *byHand
	cancel context.CancelFunc
	// ended is closed when the task is over, with its result and err.
	ended  chan struct{}
	result T
	err    error
	asked  []Step
	given  []answer
}

// answer is the payload of a request, or why there is none.
type answer struct {
	payload []byte
	failure error
}

// byHand is the sender of a task whose requests the program sends.
type byHand struct {
	sender // none: exchange does not use it
	over   kmipkit.Version
	asks   chan []Step
	tells  chan []answer
}

func (h *byHand) Version() kmipkit.Version { return h.over }

// begun says that the library has what it was given, and waits for the first Next.
func (h *byHand) begun(ctx context.Context) error {
	h.asks <- nil // stepsOf waits for it
	select {
	case <-h.tells:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// exchange is that of a task: it gives the requests of step to the program, and
// waits for the answers, which tell gives the library.
func (h *byHand) exchange(ctx context.Context, step *C.kmip_agility_step, tell func([]byte, error)) error {
	failed := func(err error) error {
		tell(nil, err)
		return err
	}
	var asked []Step
	for part := step; part != nil; part = part.next {
		request, wipe, err := requestOf(part)
		defer wipe()
		if err != nil {
			return failed(err)
		}
		asked = append(asked, Step{Request: request, Ephemeral: bool(part.ephemeral), SendOnce: bool(part.send_once)})
	}
	if ctx.Err() != nil {
		return failed(ctx.Err())
	}
	select {
	case h.asks <- asked:
	case <-ctx.Done():
		return failed(ctx.Err())
	}
	select {
	case given := <-h.tells:
		var first error
		for _, each := range given {
			tell(each.payload, each.failure)
			if first == nil {
				first = each.failure
			}
		}
		return first
	case <-ctx.Done():
		return failed(ctx.Err())
	}
}

func stepsOf[T any](version kmipkit.Version, task func(context.Context, sender) (T, error)) *Steps[T] {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Steps[T]{
		cancel: cancel, ended: make(chan struct{}),
		hand: &byHand{over: version, asks: make(chan []Step), tells: make(chan []answer)},
	}
	go func() {
		defer close(s.ended)
		s.result, s.err = task(ctx, s.hand)
	}()
	s.wait()
	return s
}

// wait is until the task asks for something, or ends.
func (s *Steps[T]) wait() {
	select {
	case s.asked = <-s.hand.asks:
	case <-s.ended:
		s.asked = nil
		s.cancel()
	}
}

// Next is what to send now, once the last was answered. One Step: send its Request
// alone (Client.SendRaw), and give its answer. Several: send them in one Batch,
// since one names the output of another, and give the answer of each in order, or
// one failure for all. None if the task ended.
//
// An *Error of StatusInvalidArgument if there are not as many answers as requests:
// those given are dropped, and nothing else changes.
func (s *Steps[T]) Next() ([]Step, error) {
	given := s.given
	s.given = nil
	if len(given) != len(s.asked) && (len(given) != 1 || given[0].failure == nil) {
		for _, each := range given {
			clear(each.payload)
		}
		return nil, argument("as many answers have to be given as requests were to be sent")
	}
	if s.isOver() {
		return nil, nil
	}
	s.hand.tells <- given
	s.wait()
	return s.asked, nil
}

func (s *Steps[T]) isOver() bool {
	select {
	case <-s.ended:
		return true
	default:
		return false
	}
}

// Answer gives the answer of a request that was sent alone: its Response Payload,
// as Client.SendRaw gives it.
func (s *Steps[T]) Answer(payload *kmipkit.Item) error {
	encoded, err := kmipkit.Encode(payload, kmipkit.EncodingTTLV)
	if err != nil {
		return err
	}
	return s.give(answer{payload: encoded})
}

// AnswerWith gives the answer of a request of a batch: a *kmipkit.DecryptResponse
// or a *kmipkit.EncryptResponse.
func (s *Steps[T]) AnswerWith(response kmipkit.Response) error {
	switch response.(type) {
	case *kmipkit.DecryptResponse, *kmipkit.EncryptResponse:
	default:
		return argument("the answer of a request of a batch is a DecryptResponse or an EncryptResponse, not %T", response)
	}
	encoded, err := payloadOf(response, nil)
	if err != nil {
		return err
	}
	return s.give(answer{payload: encoded})
}

// Fail says why a request has no answer or, given alone, why none of the message
// has. The task may end with why.
func (s *Steps[T]) Fail(why error) error {
	if why == nil {
		return argument("the error is nil")
	}
	return s.give(answer{failure: why})
}

func (s *Steps[T]) give(each answer) error {
	if len(s.asked) == 0 {
		clear(each.payload)
		return argument("there is no request to answer: Next gives it")
	}
	s.given = append(s.given, each)
	return nil
}

// Result is what the task gave, once Next gave none: what the method of the same
// name without Steps returns. An *Error of StatusInvalidArgument if the task has
// not ended.
func (s *Steps[T]) Result() (T, error) {
	if !s.isOver() {
		var none T
		return none, argument("the task has not ended: Next gives its next request")
	}
	return s.result, s.err
}

// Close ends the task, which asks for nothing more; nothing if it ended. If the
// server had made a key or a certificate Result gives it, with what was left to do
// in its Problems; otherwise its error is context.Canceled.
func (s *Steps[T]) Close() error {
	if s.isOver() {
		return nil
	}
	s.asked = nil
	s.cancel()
	<-s.ended
	return nil
}

// KeySteps is Key a request at a time, which the program sends with a client of
// KMIP version. From 1.6.0 on.
func (g *Guard) KeySteps(version kmipkit.Version, name string) *Steps[kmipkit.ID] {
	return stepsOf(version, func(ctx context.Context, by sender) (kmipkit.ID, error) {
		return g.keyWith(ctx, by, name)
	})
}

// KeyOrCreateSteps is KeyOrCreate a request at a time, as KeySteps. From 2.0.0 on.
func (g *Guard) KeyOrCreateSteps(version kmipkit.Version, recipe, name string) *Steps[*KeyInUse] {
	return stepsOf(version, func(ctx context.Context, by sender) (*KeyInUse, error) {
		return g.keyOrCreateWith(ctx, by, recipe, name)
	})
}

// RotateSteps is Rotate a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) RotateSteps(version kmipkit.Version, recipe, name string, options *RotateOptions) *Steps[*Rotated] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Rotated, error) {
		return g.rotateWith(ctx, by, recipe, name, options)
	})
}

// RotateIfDueSteps is RotateIfDue a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) RotateIfDueSteps(version kmipkit.Version, recipe, name string, options *RotateOptions) *Steps[*Rotated] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Rotated, error) {
		return g.rotateIfDueWith(ctx, by, recipe, name, options)
	})
}

// InventorySteps is Inventory a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) InventorySteps(version kmipkit.Version, options *InventoryOptions) *Steps[*Inventory] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Inventory, error) {
		return g.inventoryWith(ctx, by, options)
	})
}

// MigrateSteps is Migrate a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) MigrateSteps(version kmipkit.Version, recipe, name string) *Steps[*Rotated] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Rotated, error) {
		return g.migrateWith(ctx, by, recipe, name, nil)
	})
}

// MigrateWithSteps is MigrateWith a request at a time, as KeySteps. From 2.0.0 on.
func (g *Guard) MigrateWithSteps(version kmipkit.Version, recipe, name string, options *MigrateOptions) *Steps[*Rotated] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Rotated, error) {
		return g.migrateWith(ctx, by, recipe, name, options)
	})
}

// PlanMigrationSteps is PlanMigration a request at a time, as KeySteps. From 2.0.0 on.
func (g *Guard) PlanMigrationSteps(version kmipkit.Version, recipe, name string) *Steps[*MigrationPlan] {
	return stepsOf(version, func(ctx context.Context, by sender) (*MigrationPlan, error) {
		return g.planWith(ctx, by, recipe, name)
	})
}

// ReencryptSteps is Reencrypt a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) ReencryptSteps(version kmipkit.Version, recipe, name string, data Encrypted, options *ReencryptOptions) *Steps[*Encrypted] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Encrypted, error) {
		return g.reencryptWith(ctx, by, recipe, name, data, options)
	})
}

// SignDualSteps is SignDual a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) SignDualSteps(version kmipkit.Version, keys [2]SignWith, data []byte) *Steps[[2]KeySignature] {
	return stepsOf(version, func(ctx context.Context, by sender) ([2]KeySignature, error) {
		return g.signDualWith(ctx, by, keys, data)
	})
}

// VerifyDualSteps is VerifyDual a request at a time, as KeySteps. From 1.6.0 on.
func (g *Guard) VerifyDualSteps(version kmipkit.Version, data []byte, signatures [2]KeySignature, options *VerifyOptions) *Steps[[2]SignatureCheck] {
	return stepsOf(version, func(ctx context.Context, by sender) ([2]SignatureCheck, error) {
		return g.verifyDualWith(ctx, by, data, signatures, options)
	})
}

// ReadInventorySteps is ReadInventory a request at a time, which the program sends
// with a client of KMIP version. From 1.6.0 on.
func ReadInventorySteps(version kmipkit.Version, options *InventoryOptions) *Steps[*Inventory] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Inventory, error) {
		return readInventoryWith(ctx, by, options)
	})
}

// CertificatesSteps is Certificates a request at a time, which the program sends
// with a client of KMIP version. From 1.6.0 on.
func CertificatesSteps(version kmipkit.Version, within time.Duration, options *InventoryOptions) *Steps[*CertificateInventory] {
	return stepsOf(version, func(ctx context.Context, by sender) (*CertificateInventory, error) {
		return certificatesWith(ctx, by, within, options)
	})
}

// RenewCertificateSteps is RenewCertificate a request at a time, which the program
// sends with a client of KMIP version. From 1.6.0 on.
func RenewCertificateSteps(version kmipkit.Version, certificate kmipkit.ID, options *RenewOptions) *Steps[*Renewed] {
	return stepsOf(version, func(ctx context.Context, by sender) (*Renewed, error) {
		return renewCertificateWith(ctx, by, certificate, options)
	})
}
