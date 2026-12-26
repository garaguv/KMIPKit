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
func (g *Guard) KeyAsync(ctx context.Context, pool *kmipkit.AsyncPool, name string) (string, error) {
	return g.keyWith(ctx, byPool(pool), name)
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

// byPool is the same for a pool.
func byPool(pool *kmipkit.AsyncPool) sender {
	if pool == nil {
		return nil
	}
	return onPool{pool}
}

// onPool is a pool that, as a Client, looks at ctx before a request and not
// while it waits for the answer: it may name a new key, and the pool drops
// the answer of a request whose ctx ends.
type onPool struct{ *kmipkit.AsyncPool }

func (p onPool) Send(ctx context.Context, request kmipkit.Request, response kmipkit.Response) error {
	ctx, err := untilAnswered(ctx)
	if err != nil {
		return err
	}
	return p.AsyncPool.Send(ctx, request, response)
}

func (p onPool) SendRaw(ctx context.Context, request kmipkit.Request, options *kmipkit.CallOptions) (*kmipkit.Item, error) {
	ctx, err := untilAnswered(ctx)
	if err != nil {
		return nil, err
	}
	return p.AsyncPool.SendRaw(ctx, request, options)
}

func (p onPool) SendBatch(ctx context.Context, batch *kmipkit.Batch) (*kmipkit.BatchResults, error) {
	ctx, err := untilAnswered(ctx)
	if err != nil {
		return nil, err
	}
	return p.AsyncPool.SendBatch(ctx, batch)
}

func untilAnswered(ctx context.Context) (context.Context, error) {
	if ctx == nil {
		return nil, nil // that of the pool, if it is one WithContext gave
	}
	return context.WithoutCancel(ctx), ctx.Err()
}

// MigrateAsync is Migrate over the connections of pool: the goroutine
// waits, and no thread does. ctx may be nil.
func (g *Guard) MigrateAsync(ctx context.Context, pool *kmipkit.AsyncPool, recipe, name string) (*Rotated, error) {
	return g.migrateWith(ctx, byPool(pool), recipe, name)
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
func RenewCertificateAsync(ctx context.Context, pool *kmipkit.AsyncPool, certificate string, options *RenewOptions) (*Renewed, error) {
	return renewCertificateWith(ctx, byPool(pool), certificate, options)
}
