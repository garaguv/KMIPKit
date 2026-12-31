//go:build !kmipkit_no_async

package agility

// The tasks over an asynchronous pool. Built with the tag kmipkit_no_async,
// as the binding is for a kmipkit_c without the pool, the package has none of
// them.

import (
	"context"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// CreateKeyAsync is CreateKey over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) CreateKeyAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string) (Created, error) {
	return g.createKeyWith(ctx, byPool(pool), recipe, name)
}

// KeyAsync is Key over the connections of pool: the goroutine waits, and no
// thread does. ctx may be nil.
func (g *Guard) KeyAsync(ctx context.Context, pool *kmipkit.AsyncPool, name string) (kmipkit.ID, error) {
	return g.keyWith(ctx, byPool(pool), name)
}

// KeyOrCreateAsync is KeyOrCreate over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil. From 2.0.0 on.
func (g *Guard) KeyOrCreateAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string) (*KeyInUse, error) {
	return g.keyOrCreateWith(ctx, byPool(pool), recipe, name)
}

// RotateAsync is Rotate over the connections of pool: the goroutine waits,
// and no thread does. ctx may be nil.
func (g *Guard) RotateAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotateWith(ctx, byPool(pool), recipe, name, options)
}

// RotateIfDueAsync is RotateIfDue over the connections of pool: the
// goroutine waits, and no thread does. ctx may be nil.
func (g *Guard) RotateIfDueAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotateIfDueWith(ctx, byPool(pool), recipe, name, options)
}

// InventoryAsync is Inventory over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) InventoryAsync(ctx context.Context, pool *kmipkit.AsyncPool, options *InventoryOptions) (*Inventory, error) {
	return g.inventoryWith(ctx, byPool(pool), options)
}

// ReadInventoryAsync is ReadInventory over the connections of pool: the
// goroutine waits, and no thread does. ctx may be nil.
func ReadInventoryAsync(ctx context.Context, pool *kmipkit.AsyncPool, options *InventoryOptions) (*Inventory, error) {
	return readInventoryWith(ctx, byPool(pool), options)
}

// CheckAsync is Check over the connections of pool: the goroutine waits, and
// no thread does. ctx may be nil.
func (p *Policy) CheckAsync(ctx context.Context, pool *kmipkit.AsyncPool) (*KMSReport, error) {
	if pool == nil {
		return p.checkWith(ctx, nil)
	}
	// Not byPool: a Query names no new key, and is not waited for.
	return p.checkWith(ctx, pool)
}

// byPool is the same for a pool.
func byPool(pool *kmipkit.AsyncPool) sender {
	if pool == nil {
		return nil
	}
	return onPool{pool}
}

// onPool is a pool that, as a Client, looks at the context, given or of the
// view, before a request and not while it waits for the answer: it may name a
// new key, and what waits in the pool drops the answer when its context ends.
// A task that makes none is given the pool as it is (runSteps).
type onPool struct{ *kmipkit.AsyncPool }

// asItIs is the pool of client, if it is one.
func asItIs(client sender) sender {
	if pool, is := client.(onPool); is {
		return pool.AsyncPool
	}
	return client
}

// of is the pool for ctx, or as it is without one.
func (p onPool) of(ctx context.Context) *kmipkit.AsyncPool {
	if ctx == nil {
		return p.AsyncPool
	}
	return p.AsyncPool.WithContext(ctx)
}

func (p onPool) Send(ctx context.Context, request kmipkit.Request, response kmipkit.Response) error {
	_, err := answered(p.of(ctx).Go(request, response, nil, nil))
	return err
}

func (p onPool) SendRaw(ctx context.Context, request kmipkit.Request, options *kmipkit.CallOptions) (*kmipkit.Item, error) {
	pending, err := answered(p.of(ctx).GoRaw(request, options, nil))
	if err != nil {
		return nil, err
	}
	return pending.Payload, nil
}

// sendBatch sends a batch of client, which an onPool waits for as it does.
func sendBatch(ctx context.Context, client sender, batch *kmipkit.Batch) (*kmipkit.BatchResults, error) {
	if pool, is := client.(onPool); is {
		return pool.sendBatch(ctx, batch)
	}
	return batch.Send(ctx)
}

func (p onPool) sendBatch(ctx context.Context, batch *kmipkit.Batch) (*kmipkit.BatchResults, error) {
	pending, err := answered(p.of(ctx).GoBatch(batch, nil))
	if err != nil {
		return nil, err
	}
	return pending.Results, nil
}

// answered is pending with its answer, or how it failed.
func answered(pending *kmipkit.Pending, err error) (*kmipkit.Pending, error) {
	if err != nil {
		return nil, err
	}
	<-pending.Done
	return pending, pending.Err
}

// MigrateAsync is Migrate over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) MigrateAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string) (*Rotated, error) {
	return g.migrateWith(ctx, byPool(pool), recipe, name, nil)
}

// MigrateWithAsync is MigrateWith over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil. From 2.0.0 on.
func (g *Guard) MigrateWithAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string, options *MigrateOptions) (*Rotated, error) {
	return g.migrateWith(ctx, byPool(pool), recipe, name, options)
}

// PlanMigrationAsync is PlanMigration over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil. From 2.0.0 on.
func (g *Guard) PlanMigrationAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string) (*MigrationPlan, error) {
	return g.planWith(ctx, byPool(pool), recipe, name)
}

// ReencryptAsync is Reencrypt over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) ReencryptAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string, data Encrypted, options *ReencryptOptions) (*Encrypted, error) {
	return g.reencryptWith(ctx, byPool(pool), recipe, name, data, options)
}

// SignDualAsync is SignDual over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) SignDualAsync(ctx context.Context, pool *kmipkit.AsyncPool, keys [2]SignWith, data []byte) ([2]KeySignature, error) {
	return g.signDualWith(ctx, byPool(pool), keys, data)
}

// VerifyDualAsync is VerifyDual over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) VerifyDualAsync(ctx context.Context, pool *kmipkit.AsyncPool, data []byte, signatures [2]KeySignature, options *VerifyOptions) ([2]SignatureCheck, error) {
	return g.verifyDualWith(ctx, byPool(pool), data, signatures, options)
}

// CertificatesAsync is Certificates over the connections of pool: the
// goroutine waits, and no thread does. ctx may be nil.
func CertificatesAsync(ctx context.Context, pool *kmipkit.AsyncPool, within time.Duration, options *InventoryOptions) (*CertificateInventory, error) {
	return certificatesWith(ctx, byPool(pool), within, options)
}

// RenewCertificateAsync is RenewCertificate over the connections of pool:
// the goroutine waits, and no thread does. ctx may be nil.
func RenewCertificateAsync(ctx context.Context, pool *kmipkit.AsyncPool, certificate kmipkit.ID, options *RenewOptions) (*Renewed, error) {
	return renewCertificateWith(ctx, byPool(pool), certificate, options)
}
