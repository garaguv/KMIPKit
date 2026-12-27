// Roll out a stricter policy without breaking a running program: first in
// warn mode, where every request still goes out and what the policy would
// refuse is reported; then enforced; then replaced while the program runs,
// as a refresh from outside would. The server is named as for every
// example (examples/internal/common).
//
//	go run ./examples/policy_rollout
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// The stricter policy: symmetric keys of 256 bits only.
const strict = `format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
`

// What it is replaced with: 128 bits allowed again, and reported.
const relaxed = `format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
`

// [report]
// report prints what the policy found: on the goroutine that sends the
// request.
func report(finding agility.Finding) {
	what := "found"
	switch finding.Kind {
	case agility.FindingRefused:
		what = "refused"
	case agility.FindingWarned:
		what = "warned"
	case agility.FindingFilled:
		what = "filled in"
	}
	applied := ""
	if !finding.Enforced {
		applied = " (would be, once enforced)"
	}
	fmt.Printf("policy %s, rule %s: %s%s: %s\n", finding.Policy, finding.Rule, what, applied, finding.Message)
}

// [/report]

// shortKey makes an AES key of 128 bits: what the stricter policy retires.
func shortKey(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	var made kmipkit.CreateResponse
	err := client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmAES, 128), &made)
	return made.UniqueIdentifier, err
}

func example(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	// [rollout]
	// 1. Warn mode: the key is made, and the finding says what would be
	//    refused.
	if err := guard.OnFinding(report); err != nil {
		return err
	}
	first, err := shortKey(ctx, client)
	if err != nil {
		return err
	}
	fmt.Println("warn mode: made", first)
	common.Retire(ctx, client, first)

	// 2. Enforced: the same request is refused, and nothing is sent.
	if err := guard.SetMode(agility.ModeEnforce); err != nil {
		return err
	}
	made, err := shortKey(ctx, client)
	if err == nil {
		common.Retire(ctx, client, made)
		return fmt.Errorf("the enforced policy did not refuse a 128-bit key")
	}
	refused := common.Refused(err)
	if refused == "" {
		return err
	}
	fmt.Println("enforced: refused:", refused)

	// 3. A new policy, put in force while the program runs: the requests
	//    sent from now on follow it.
	next, err := agility.PolicyFromYAML(relaxed)
	if err != nil {
		return err
	}
	defer next.Close()
	if err := guard.SetPolicy(next); err != nil {
		return err
	}
	last, err := shortKey(ctx, client)
	if err != nil {
		return err
	}
	fmt.Println("policy relaxed: made", last)
	common.Retire(ctx, client, last)
	return nil
	// [/rollout]
}

func main() {
	policy, err := agility.PolicyFromYAML(strict)
	common.Exit(err)
	defer policy.Close()
	// Warn mode: nothing is refused yet, everything is reported.
	guard, err := agility.NewGuard(policy, agility.ModeWarn)
	common.Exit(err)
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	common.Exit(err)
	defer client.Close()
	common.Exit(example(context.Background(), client, guard))
}
