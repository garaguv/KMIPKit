package kmipkit

// Destroying an object and all trace of it: a convenience of this library over
// several operations of KMIP, not an operation of its own (Rust's
// `client.plan_purge(id, reason)` and `client.purge(&plan)`).

/*
#include <stdlib.h>
#include "kmipkit.h"
*/
import "C"

import (
	"context"
	"unsafe"
)

// PurgeLink is what an object is linked to (PurgePlan.Links). From 2.0.0 on.
type PurgeLink struct {
	_ struct{}

	// LinkType is how.
	LinkType LinkType
	// Object is to which object.
	Object ID
}

// PurgePlan is what Purge would do to an object, and all that it compares before:
// what PlanPurge read. Of one moment: it is not for later, nor for a second time. Its
// String is for a person to read before saying yes. To change a field changes
// nothing of what Purge does. From 2.0.0 on.
type PurgePlan struct {
	_ struct{}

	// KMIPVersion is the version of KMIP of the connection, as "3.0".
	KMIPVersion string
	// VendorIdentification is who the server says it is, or empty. With the two after
	// it, what tells one server from another.
	VendorIdentification string
	// ServerName is its Server Name, or empty.
	ServerName string
	// ServerSerialNumber is its Server Serial Number, or empty.
	ServerSerialNumber string
	// UniqueIdentifier is the object, as the server identifies it.
	UniqueIdentifier ID
	// ObjectType is its Object Type.
	ObjectType ObjectType
	// InitialDate is when it was made, in seconds since 1970.
	InitialDate int64
	// State is its State.
	State State
	// Names are its names.
	Names []string
	// CryptographicAlgorithm is its Cryptographic Algorithm, or 0.
	CryptographicAlgorithm CryptographicAlgorithm
	// CryptographicLength is its Cryptographic Length, or 0.
	CryptographicLength int32
	// Links is what it is linked to, which stays as it is.
	Links []PurgeLink
	// ReasonCode is why, as the program said it, or 0.
	ReasonCode RevocationReasonCode
	// ReasonMessage is the message of that reason, or empty.
	ReasonMessage string
	// Steps is what would be asked for, in order.
	Steps []Operation

	text string
	plan []byte
}

// String is the plan as text of several lines.
func (p *PurgePlan) String() string {
	if p == nil {
		return "<nil>"
	}
	return p.text
}

// Purged is what Purge did. From 2.0.0 on.
type Purged struct {
	_ struct{}

	// UniqueIdentifier is the object that was.
	UniqueIdentifier ID
	// Done is what was done to it, in order.
	Done []Done
	// Confirmed is whether the server, asked after, says that there is no such object:
	// that it no longer shows it to this client, and nothing of its disks.
	Confirmed bool
}

func (p *PurgePlan) read(from unsafe.Pointer) {
	c := (*C.kmip_purge_plan)(from)
	*p = PurgePlan{
		KMIPVersion:            goText(c.kmip_version),
		VendorIdentification:   goText(c.vendor_identification),
		ServerName:             goText(c.server_name),
		ServerSerialNumber:     goText(c.server_serial_number),
		UniqueIdentifier:       getID(c.unique_identifier),
		ObjectType:             ObjectType(c.object_type),
		InitialDate:            int64(c.initial_date),
		State:                  State(c.state),
		Names:                  getTexts(c.names),
		CryptographicAlgorithm: CryptographicAlgorithm(c.cryptographic_algorithm),
		CryptographicLength:    int32(c.cryptographic_length),
		ReasonCode:             RevocationReasonCode(c.reason_code),
		ReasonMessage:          goText(c.reason_message),
		Steps:                  getU32List[Operation](c.steps),
		text:                   goText(c.text),
		plan:                   getBytes(c.plan),
	}
	for _, link := range unsafe.Slice(c.links.items, int(c.links.count)) {
		p.Links = append(p.Links, PurgeLink{LinkType: LinkType(link.link_type), Object: getID(link.object)})
	}
}

// write is the kmip_purge_plan of a purge: of it the library reads the plan alone.
func (p *PurgePlan) write(a *arena) *C.kmip_purge_plan {
	c := (*C.kmip_purge_plan)(a.alloc(C.sizeof_kmip_purge_plan))
	c.size = C.sizeof_kmip_purge_plan
	if p != nil {
		c.plan = a.bytes(p.plan)
	}
	return c
}

func (p *Purged) read(from unsafe.Pointer) {
	c := (*C.kmip_purged)(from)
	*p = Purged{
		UniqueIdentifier: getID(c.unique_identifier),
		Done:             getDone(c.done),
		Confirmed:        bool(c.confirmed),
	}
}

func getDone(list C.kmip_done_list) (all []Done) {
	for _, d := range unsafe.Slice(list.items, int(list.count)) {
		one := Done{Operation: Operation(d.operation), Sure: bool(d.sure)}
		if d.has_object {
			one.Object = ptrTo(getID(d.object))
		}
		all = append(all, one)
	}
	return all
}

// PlanPurge says what Purge would do to the object id, and changes nothing: it reads
// who the server is, what it does and what the object is.
//
//	plan, err := client.PlanPurge(ctx, kmipkit.TextID(key), nil, nil)
//	fmt.Println(plan)
//	if yes {
//		purged, err := client.Purge(ctx, plan, nil)
//	}
//
// The steps depend on the State: Deactivate if it is Active, or Revoke if reason (a
// RevocationReason{...}, or nil) is a compromise; Destroy, unless it is
// destroyed already; and Obliterate. The reason is sent only with the first. options
// is what each request is sent with: settings, a time limit and fields of the header;
// or nil.
//
// KMIP 3.0 only: before it there is no Obliterate, and it is StatusInvalidRequest with
// nothing sent; so is a server that does not list one of the steps in its Query. A
// type, a state, a date or a name that the server does not say, or that cannot be
// read, is StatusInvalidResponse. From 2.0.0 on.
//
// Rust: `client.plan_purge(id, reason)`.
func (c *Client) PlanPurge(ctx context.Context, id ID, reason ItemSource, options *CallOptions) (*PurgePlan, error) {
	plan, given := &PurgePlan{}, itemOf(reason)
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named, why, call := a.idPointer(id), a.item(given), a.call(options)
		if a.err != nil {
			return a.err
		}
		out := (*C.kmip_purge_plan)(a.alloc(C.sizeof_kmip_purge_plan))
		out.size = C.sizeof_kmip_purge_plan
		var failure *C.kmip_error
		if status := C.kmip_plan_purge(client, named, why, call, out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(unsafe.Pointer(out))
		plan.read(unsafe.Pointer(out))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// Purge destroys the object of plan and has the server erase all trace of it, FOR
// EVER: the steps of the plan, all of them and no other.
//
// Before the first it reads again who the server is and what the object is. If
// anything is not as in the plan (another server or version, another state, a name that
// it did not have, no such object), it is StatusPlanChanged, and nothing was touched.
// Every step is sent once. If one is refused or has no answer no other is sent, and the
// error has Values.Interrupted, with what was done and whether it is sure in
// Values.Done. After either, make another plan.
//
// KMIP HAS NO REQUEST THAT COMPARES AND DESTROYS. Between the last reading and Destroy
// there is a moment in which another program can begin to use the object, or give it a
// name, and it is destroyed all the same; or put another in its place with the same
// identifier, and then that one is. While a purge runs, nobody else should change the
// object.
//
// What only the object opens is LOST: data, and every key that was wrapped with it,
// which KMIP does not list. The audit log and the backups of the server stay, and so do the links of other
// objects to it, the keys derived from it and the copies given out or wrapped.
// options is as in PlanPurge. From 2.0.0 on.
//
// Rust: `client.purge(&plan)`.
func (c *Client) Purge(ctx context.Context, plan *PurgePlan, options *CallOptions) (*Purged, error) {
	purged := &Purged{}
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		told, call := plan.write(a), a.call(options)
		if a.err != nil {
			return a.err
		}
		out := (*C.kmip_purged)(a.alloc(C.sizeof_kmip_purged))
		out.size = C.sizeof_kmip_purged
		var failure *C.kmip_error
		if status := C.kmip_purge(client, told, call, out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(unsafe.Pointer(out))
		purged.read(unsafe.Pointer(out))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return purged, nil
}

// PlanPurge is Client.PlanPurge on a connection of the pool. From 2.0.0 on.
func (p *Pool) PlanPurge(ctx context.Context, id ID, reason ItemSource, options *CallOptions) (*PurgePlan, error) {
	// Before a connection is taken: it may use the pool.
	if given := itemOf(reason); given != nil {
		reason = given
	} else {
		reason = nil
	}
	client, err := p.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.PlanPurge(ctx, id, reason, options)
}

// Purge is Client.Purge on a connection of the pool: it destroys the object of plan
// FOR EVER. Read there what it cannot guarantee. From 2.0.0 on.
func (p *Pool) Purge(ctx context.Context, plan *PurgePlan, options *CallOptions) (*Purged, error) {
	client, err := p.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.Purge(ctx, plan, options)
}
