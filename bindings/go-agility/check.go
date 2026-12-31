package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/cgo"
	"strings"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Capability is whether a KMS can make the key of a recipe.
type Capability string

const (
	// CapabilityYes: the verification made such a key on this product, over
	// this version of KMIP.
	CapabilityYes Capability = "yes"
	// CapabilityNo: the server does not say it can, that version of KMIP
	// does not have what the recipe asks, or the verification was refused
	// such a key.
	CapabilityNo Capability = "no"
	// CapabilityUnknown: nothing says; or an answer of a newer library that
	// this package does not know.
	CapabilityUnknown Capability = "unknown"
)

// UnmarshalText reads what the library says.
func (c *Capability) UnmarshalText(text []byte) error {
	switch read := Capability(text); read {
	case CapabilityYes, CapabilityNo:
		*c = read
	default:
		*c = CapabilityUnknown
	}
	return nil
}

// RecipeCheck is what a check found of the recipe Recipe, and why.
type RecipeCheck struct {
	_ struct{}

	Recipe string     `json:"recipe"`
	Can    Capability `json:"can"`
	Why    string     `json:"why"`
}

// MeasuredOn is the version of a product whose verification a report
// compares with: the server's own may be another.
type MeasuredOn struct {
	_ struct{}

	Product string `json:"product"`
	Version string `json:"version"`
}

// KMSReport is what a KMS can do of what a policy asks.
type KMSReport struct {
	_ struct{}

	// VendorIdentification, ServerName, ProductName and ServerVersion are
	// what the server says it is; "" for what it does not say.
	VendorIdentification string `json:"vendor"`
	ServerName           string `json:"server"`
	ProductName          string `json:"product"`
	ServerVersion        string `json:"server_version"`
	// Version is the version of KMIP of the connection.
	Version kmipkit.Version `json:"-"`
	// Measured is what the recipes were compared with; nil if the product
	// is not recognised, or was not verified over this version of KMIP.
	Measured *MeasuredOn `json:"measured"`
	// Recipes are those of the policy, in its order.
	Recipes []RecipeCheck `json:"recipes"`
	// JSON is the library's JSON of it, as it was read: the document that every
	// language gives. "" in one that a program made. From 1.6.0 on.
	JSON string `json:"-"`
}

// UnmarshalJSON reads what the library says.
func (r *KMSReport) UnmarshalJSON(data []byte) error {
	type plain KMSReport // without this method
	read := struct {
		*plain
		KMIP string `json:"kmip"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	var major, minor uint8
	if _, err := fmt.Sscanf(read.KMIP, "%d.%d", &major, &minor); err != nil {
		return fmt.Errorf("%q is not a version of KMIP", read.KMIP)
	}
	r.Version = kmipkit.Version(major)<<8 | kmipkit.Version(minor)
	r.JSON = string(data)
	return nil
}

// KMSCheck is one connection registered with Store.CheckWith, checked: its
// Report or, if it is nil, the Failure: why the KMS could not be asked.
type KMSCheck struct {
	_ struct{}

	Name    string
	Report  *KMSReport
	Failure string
}

// UnmarshalJSON reads what the library says.
func (k *KMSCheck) UnmarshalJSON(data []byte) error {
	var read struct {
		Name  string  `json:"name"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	*k = KMSCheck{Name: read.Name}
	if read.Error != nil {
		k.Failure = *read.Error
		return nil
	}
	if err := json.Unmarshal(data, &k.Report); err != nil {
		return err
	}
	// What it is without the name of the connection, as the report of Policy.Check.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	delete(fields, "name")
	var report strings.Builder
	encoder := json.NewEncoder(&report)
	encoder.SetEscapeHTML(false) // as the library writes it
	err := encoder.Encode(fields)
	k.Report.JSON = strings.TrimSuffix(report.String(), "\n")
	return err
}

// CheckState is how a program answered to a check.
type CheckState string

const (
	// CheckDone: it checked its KMSs.
	CheckDone CheckState = "checked"
	// CheckNoConnections: it registered no connection to check.
	CheckNoConnections CheckState = "no connections"
	// CheckInvalid: it cannot read the policy, which is valid for the
	// server (another version of the library).
	CheckInvalid CheckState = "invalid"
	// CheckUnsupported: it does not know how to check.
	CheckUnsupported CheckState = "unsupported"
	// CheckNotConnected: the server knows the program, and it has no
	// connection that listens now.
	CheckNotConnected CheckState = "not connected"
	// CheckNoAnswer: it did not answer in time, or its connection ended.
	CheckNoAnswer CheckState = "no answer"
	// CheckFailed: it refused the question, its answer cannot be read, or it
	// has no line in clients.yaml any more and was not asked.
	CheckFailed CheckState = "failed"
	// CheckOther: a state of a newer library that this package does not
	// know.
	CheckOther CheckState = "other"
)

// UnmarshalText reads what the library says.
func (s *CheckState) UnmarshalText(text []byte) error {
	switch read := CheckState(text); read {
	case CheckDone, CheckNoConnections, CheckInvalid, CheckUnsupported,
		CheckNotConnected, CheckNoAnswer, CheckFailed:
		*s = read
	default:
		*s = CheckOther
	}
	return nil
}

// CheckOutcome is what a program answered to a check, or why there is no
// answer: with CheckDone its Connections, each apart; with CheckInvalid and
// CheckFailed, Why.
type CheckOutcome struct {
	_ struct{}

	State       CheckState `json:"state"`
	Connections []KMSCheck `json:"connections"`
	Why         string     `json:"why"`
}

// CheckAnswer is what one program answered to CentralServer.Check.
type CheckAnswer struct {
	_ struct{}

	// CN is the Common Name of the program's certificate.
	CN string `json:"cn"`
	// Connection is the number of its connection, from 1, as in the
	// server's status: two programs may have one name. 0 if it is not
	// connected.
	Connection uint64       `json:"connection"`
	Outcome    CheckOutcome `json:"outcome"`
	// HasTrouble is whether it did not answer, or one of its KMSs could not
	// be asked or cannot make the key of a recipe. A recipe not known, or a
	// program without connections to check, is not trouble.
	HasTrouble bool `json:"trouble"`
	// JSON is the library's JSON of it, as it was read: the document that every
	// language gives. "" in one that a program made. From 1.6.0 on.
	JSON string `json:"-"`
}

// UnmarshalJSON reads what the library says.
func (a *CheckAnswer) UnmarshalJSON(data []byte) error {
	type plain CheckAnswer // without this method
	a.JSON = string(data)
	return json.Unmarshal(data, (*plain)(a))
}

// checked is the T in the JSON that f gives.
func checked[T any](f func(**C.char, **C.kmip_agility_error) C.kmip_status) (T, error) {
	var out *C.char
	var value T
	if err := call(func(e **C.kmip_agility_error) C.kmip_status { return f(&out, e) }); err != nil {
		return value, err
	}
	return readCheck[T](taken(out))
}

func readCheck[T any](text string) (T, error) {
	var value T
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return value, &Error{
			Kind:    StatusInternal,
			Message: "kmipkit-agility: the library's answer to a check cannot be read: " + err.Error(),
		}
	}
	return value, nil
}

// wait is how long the answers are waited for, in milliseconds.
func wait(d time.Duration) (C.uint64_t, error) {
	if d < 0 {
		return 0, argument("the wait is negative (%v)", d)
	}
	return milliseconds(d), nil
}

// CheckAsks is what Policy.CheckAnswer reads of a Query. From 1.2.0 on.
func CheckAsks() []kmipkit.QueryFunction {
	return []kmipkit.QueryFunction{
		kmipkit.QueryFunctionQueryOperations, kmipkit.QueryFunctionQueryObjects,
		kmipkit.QueryFunctionQueryServerInformation,
	}
}

// Check says whether the server of client can make the key of each recipe,
// as far as can be known without making one: a Query is sent and nothing
// else, and the policy is not applied (docs/agility.md#can-the-kms-do-it).
// The Query passes the client's hook, as any other request. If it fails, the
// client's own error, and an *Error if its answer cannot be read.
func (p *Policy) Check(ctx context.Context, client *kmipkit.Client) (*KMSReport, error) {
	return p.checkWith(ctx, byClient(client))
}

// checkWith is Check with either.
func (p *Policy) checkWith(ctx context.Context, client sender) (*KMSReport, error) {
	if client == nil {
		return nil, argument("the client is nil")
	}
	// A copy, taken before the Query: nothing is sent for a closed policy, and
	// the client's hook may close this one without waiting for itself.
	pointer, err := p.get()
	if err != nil {
		return nil, err
	}
	policy := copyOf(pointer)
	p.done()
	defer policy.close()
	answer, err := client.SendRaw(ctx, &kmipkit.QueryRequest{QueryFunctions: CheckAsks()}, nil)
	if err != nil {
		return nil, err
	}
	return policy.CheckAnswer(answer, client.Version())
}

// CheckAnswer is the report of Check from the answer of a server to a Query
// of CheckAsks that the program sent itself, with an AsyncPool for example:
// nothing is sent. answer is its payload, as SendRaw of a client or of a pool
// gives it, and version that of KMIP it was asked over. An *Error if it
// cannot be read. From 1.2.0 on.
func (p *Policy) CheckAnswer(answer *kmipkit.Item, version kmipkit.Version) (*KMSReport, error) {
	if answer == nil {
		return nil, argument("the answer is nil")
	}
	pointer, err := p.get()
	if err != nil {
		return nil, err
	}
	defer p.done()
	payload, err := kmipkit.Encode(answer, kmipkit.EncodingTTLV)
	if err != nil {
		return nil, err
	}
	return checked[*KMSReport](func(out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_report(pointer, C.uint32_t(version),
			(*C.uint8_t)(unsafe.SliceData(payload)), C.size_t(len(payload)), out, e)
	})
}

// CheckWith lets a central server ask whether the KMS of connection can
// make the keys of a policy (CentralServer.Check). The store opens the
// connection for each check; the server is told name, what the KMS says it
// is and what it can do. The same name again replaces it. Only a store of
// SourceCentral is ever asked.
func (s *Store) CheckWith(name string, connection Connection) error {
	if connection.needsAClient() {
		return s.CheckWithFunc(name, connection.itself)
	}
	var texts cstrings
	defer texts.free()
	return connection.withC(&texts, func(c *C.kmip_agility_connection) error {
		return s.checkWith(name, c, 0)
	})
}

// CheckWithFunc is CheckWith, connecting each time as connect says then, as in
// SourceKMIPFunc. To replace one waits for a call of it in progress, so it
// cannot be done inside one. From 1.5.0 on.
func (s *Store) CheckWithFunc(name string, connect func() (Connection, error)) error {
	c, handle, err := asking(connect)
	if err != nil {
		return err
	}
	return s.checkWith(name, &c, handle)
}

// checkWith gives c, which asks the function of handle (0: none), to the library.
func (s *Store) checkWith(name string, c *C.kmip_agility_connection, handle cgo.Handle) error {
	var texts cstrings
	defer texts.free()
	cName := texts.text(name)
	pointer, err := s.get()
	if err == nil {
		defer s.done()
		err = texts.err
	}
	if err != nil {
		if handle != 0 {
			handle.Delete()
		}
		return err
	}
	return s.checks.of(name).change(handle, func() error {
		return call(func(e **C.kmip_agility_error) C.kmip_status {
			return C.kmip_agility_store_check_with(pointer, cName, c, e)
		})
	})
}

// Check asks the programs that listen, and whose Common Name matches cn
// (where * stands for any text), whether the KMSs they registered with
// Store.CheckWith can make the keys of policy: the text of a policy, which
// need not be published nor signed, and which no program applies. It waits
// for the answers at most atMost, an hour at most; 0 does not wait. One
// answer for each program, in the order of the names. An *Error of
// StatusInvalidPolicy if the policy is not valid.
func (s *CentralServer) Check(policy, cn string, atMost time.Duration) ([]CheckAnswer, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var texts cstrings
	defer texts.free()
	cPolicy, cName := texts.text(policy), texts.text(cn)
	if texts.err != nil {
		return nil, texts.err
	}
	waitMS, err := wait(atMost)
	if err != nil {
		return nil, err
	}
	return checked[[]CheckAnswer](func(out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_check(pointer, cPolicy, cName, waitMS, out, e)
	})
}

// CheckWithServer has the central server that runs with the state folder
// state, in this process or another, do what CentralServer.Check does, as
// the command kmipkit-agility-server check: the question is left in that
// folder, where the caller must be able to write. An *Error of StatusFailed
// if the policy is not valid or no server answers.
func CheckWithServer(state, policy, cn string, atMost time.Duration) ([]CheckAnswer, error) {
	var texts cstrings
	defer texts.free()
	cState, cPolicy, cName := texts.text(state), texts.text(policy), texts.text(cn)
	if texts.err != nil {
		return nil, texts.err
	}
	waitMS, err := wait(atMost)
	if err != nil {
		return nil, err
	}
	return checked[[]CheckAnswer](func(out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_check_with_server(cState, cPolicy, cName, waitMS, out, e)
	})
}
