package provider

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// server is the KMS: what the resources ask of it, over the binding.
type server struct{ *kmipkit.Pool }

// facts are the attributes of an object the provider looks at. What the
// server does not say is zero.
type facts struct {
	// id is the identifier the server took.
	id         kmipkit.ID
	objectType kmipkit.ObjectType
	state      kmipkit.State
	// stateUnread is that the server gave a State that cannot be read.
	stateUnread bool
	names       []string
	algorithm   uint32
	length      int32
	curve       uint32
	usage       *kmipkit.CryptographicUsageMask
	// publicKey is what a link says: of no kind (linked).
	publicKey string
	custom    map[string]string
}

// customVendor is the Vendor Identification of an attribute a client made
// up (Vendor Attribute: KMIP 2.1 section 4.60, KMIP 3.0 section 4.70).
const customVendor = "x"

// customName is the vendor and the name of a custom attribute, from the
// key a configuration writes: "name", or "vendor:name".
func customName(key string) (vendor, name string) {
	if vendor, name, ok := strings.Cut(key, ":"); ok {
		return vendor, name
	}
	return customVendor, key
}

// customAttribute is a custom attribute as KMIP writes it.
func customAttribute(key, value string) *kmipkit.Item {
	vendor, name := customName(key)
	return kmipkit.Structure(kmipkit.TagAttribute,
		kmipkit.Text(kmipkit.TagVendorIdentification, vendor),
		kmipkit.Text(kmipkit.TagAttributeName, name),
		kmipkit.Text(kmipkit.TagAttributeValue, value))
}

// customReference asks for a custom attribute, or deletes it.
func customReference(key string) *kmipkit.Item {
	vendor, name := customName(key)
	return kmipkit.Structure(kmipkit.TagAttributeReference,
		kmipkit.Text(kmipkit.TagVendorIdentification, vendor),
		kmipkit.Text(kmipkit.TagAttributeName, name))
}

// read asks for the attributes of the object id, and for the custom ones
// named; nil if the server no longer has the object, or only its record. An
// identifier as text may be one that a person wrote, or of a state that does not
// say its kind: KMIP 3.0 has two, and the other is tried too.
func (s *server) read(ctx context.Context, id kmipkit.ID, custom ...string) (*facts, error) {
	client, err := s.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return s.readWith(ctx, client, asSent(client, id), custom...)
}

// asSent is id as the connection can write it: only KMIP 3.0 has a Reference, and
// the provider may speak another version than when the state kept that it is one.
func asSent(client *kmipkit.Client, id kmipkit.ID) kmipkit.ID {
	if id.Kind == kmipkit.IDReference && client.Version() != kmipkit.Version30 {
		return kmipkit.TextID(id.Text)
	}
	return id
}

// ofUnknownKind says whether id may also be a Reference: nobody kept that it is.
func ofUnknownKind(client *kmipkit.Client, id kmipkit.ID) bool {
	return id.Kind == kmipkit.IDText && client.Version() == kmipkit.Version30
}

func (s *server) readWith(ctx context.Context, client *kmipkit.Client, id kmipkit.ID, custom ...string) (*facts, error) {
	options := []kmipkit.GetAttributesOption{}
	for _, tag := range []kmipkit.Tag{
		kmipkit.TagObjectType, kmipkit.TagState, kmipkit.TagName, kmipkit.TagCryptographicAlgorithm,
		kmipkit.TagCryptographicLength, kmipkit.TagCryptographicDomainParameters,
		kmipkit.TagCryptographicUsageMask, kmipkit.LinkTag(kmipkit.LinkTypePublicKeyLink, client.Version()),
	} {
		options = append(options, kmipkit.WithAttributeReference(tag))
	}
	for _, key := range custom {
		options = append(options, kmipkit.WithAttributeReference(customReference(key)))
	}
	answer, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id, options...))
	if gone(err) && ofUnknownKind(client, id) {
		return s.readWith(ctx, client, kmipkit.ReferenceID(id.Text), custom...)
	}
	if gone(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := factsOf(answer.Attributes)
	if f != nil {
		f.id = id
		f.stateUnread = slices.ContainsFunc(answer.UnreadAttributes, func(item *kmipkit.Item) bool {
			return item.Tag == kmipkit.TagState
		})
	}
	return f, nil
}

// factsOf reads the attributes; nil for the record of a destroyed object.
func factsOf(all *kmipkit.Attributes) *facts {
	number := func(tag kmipkit.Tag) uint32 {
		value, _ := all.Get(tag).AsEnumeration()
		return value
	}
	f := &facts{
		objectType: kmipkit.ObjectType(number(kmipkit.TagObjectType)),
		state:      kmipkit.State(number(kmipkit.TagState)),
		algorithm:  number(kmipkit.TagCryptographicAlgorithm),
		custom:     map[string]string{},
	}
	if f.state == kmipkit.StateDestroyed || f.state == kmipkit.StateDestroyedCompromised {
		return nil
	}
	f.length, _ = all.Get(kmipkit.TagCryptographicLength).AsInteger()
	f.curve, _ = all.Get(kmipkit.TagCryptographicDomainParameters).Child(kmipkit.TagRecommendedCurve).AsEnumeration()
	if mask, ok := all.Get(kmipkit.TagCryptographicUsageMask).AsInteger(); ok {
		usage := kmipkit.CryptographicUsageMask(uint32(mask))
		f.usage = &usage
	}
	for _, item := range all.All(0) {
		// One by its Name (KMIP 3.0) is not followed: it is not its identifier.
		if kind, to, ok := item.Link(); ok && kind == kmipkit.LinkTypePublicKeyLink && item.Type != kmipkit.ItemTypeNameReference {
			f.publicKey = to
		}
	}
	for _, item := range all.All(kmipkit.TagName) {
		// A structure in KMIP 2.x, a text in 3.0.
		name, ok := item.AsText()
		if !ok {
			name, _ = item.Child(kmipkit.TagNameValue).AsText()
		}
		if name != "" {
			f.names = append(f.names, name)
		}
	}
	for _, item := range all.All(kmipkit.TagAttribute) {
		vendor, _ := item.Child(kmipkit.TagVendorIdentification).AsText()
		name, _ := item.Child(kmipkit.TagAttributeName).AsText()
		if value, ok := item.Child(kmipkit.TagAttributeValue).AsText(); ok {
			f.custom[vendor+":"+name] = value
		}
	}
	return f
}

// customValue is the value of a custom attribute by the key a
// configuration writes.
func (f *facts) customValue(key string) (string, bool) {
	vendor, name := customName(key)
	value, ok := f.custom[vendor+":"+name]
	return value, ok
}

// find gives the objects with the name, of the type if it is not 0: only
// those that have that very name and are not destroyed, whatever the
// server makes of a Locate.
func (s *server) find(ctx context.Context, name string, objectType kmipkit.ObjectType) ([]kmipkit.ID, error) {
	ids, err := everyPage(func(received int) (*kmipkit.LocateResponse, error) {
		options := []kmipkit.LocateOption{kmipkit.WithName(name)}
		if objectType != 0 {
			options = append(options, kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagObjectType, objectType)))
		}
		if received > 0 {
			options = append(options, kmipkit.WithOffsetItems(int32(min(received, math.MaxInt32))))
		}
		return s.Locate(ctx, kmipkit.NewLocateRequest(options...))
	})
	if err != nil {
		return nil, err
	}
	var found []kmipkit.ID
	for _, id := range ids {
		f, err := s.read(ctx, id)
		if err != nil {
			return nil, err
		}
		if f != nil && slices.Contains(f.names, name) && (objectType == 0 || f.objectType == objectType) {
			found = append(found, id)
		}
	}
	return found, nil
}

// most is how many identifiers a Locate of a name may bring, page after
// page: a server that always gives others would never end.
const most = 100_000

// mostBytes is how long they may be together, of any length each.
const mostBytes = 16 << 20

// longest is how long the search of a name may take, what Terraform's own
// providers give an operation: each identifier is one more question, and each
// answer may take as long as exchange_timeout. The tests change it.
var longest = 20 * time.Minute

// everyPage gives the identifiers of every page, each once. page is given
// how many came in the pages before. Not all of them is an error: the object
// wanted may be one that is missing.
func everyPage(page func(received int) (*kmipkit.LocateResponse, error)) ([]kmipkit.ID, error) {
	var ids []kmipkit.ID
	known := map[kmipkit.ID]bool{}
	received, size := 0, 0
	count := -1    // the most the server has said there are
	again := false // whether the last page brought nothing new
	for {
		located, err := page(received)
		if err != nil {
			return nil, err
		}
		before := len(ids)
		received += len(located.UniqueIdentifiers)
		for _, id := range located.UniqueIdentifiers {
			if err := ofObject(id); err != nil {
				return nil, err
			}
			if !known[id] {
				known[id] = true
				ids = append(ids, id)
				size += len(id.Text)
			}
		}
		if size > mostBytes {
			return nil, fmt.Errorf("the identifiers that the server gives for the name are more than %d MiB", mostBytes>>20)
		}
		if len(ids) > most {
			return nil, fmt.Errorf("the server says that more than %d objects have the name", most)
		}
		// A server need not say how many there are, and below 0 says nothing.
		if located.LocatedItems != nil {
			count = max(count, int(*located.LocatedItems))
		}
		if count >= 0 && len(ids) >= count {
			return ids, nil
		}
		empty := len(located.UniqueIdentifiers) == 0
		// One that comes twice may be counted twice too.
		if empty && received >= count {
			return ids, nil
		}
		// A page with nothing new proves nothing: it is of a server that does not
		// look at Offset Items, or that gives each object twice, and has others after
		// it. One is let pass, and not two together.
		repeated := again
		again = len(ids) == before
		if !empty && !(again && repeated) {
			continue
		}
		if count >= 0 {
			return nil, fmt.Errorf("the server says that %d objects have the name, and gives %d", count, len(ids))
		}
		return nil, fmt.Errorf("more objects than the %d that the server gives may have the name: "+
			"asked for the next ones, it gave the same again. Give the identifier of the object", len(ids))
	}
}

// ofObject fails if what the server names an object by is not its identifier:
// as text it might be that of another object.
func ofObject(id kmipkit.ID) error {
	if id.Kind != kmipkit.IDText && id.Kind != kmipkit.IDReference {
		return fmt.Errorf("the server answered with %s, which is not the identifier of an object", shown(id.String()))
	}
	return nil
}

// linked is the object id that a link of the object of says. KMIP 3.0 writes
// every link as a Reference, whichever kind the server takes: that of of, which
// it took.
func linked(id string, of kmipkit.ID) kmipkit.ID {
	if of.Kind == kmipkit.IDReference {
		return kmipkit.ReferenceID(id)
	}
	return kmipkit.TextID(id)
}

// one is the only object with the name; an error if there is none or more.
func (s *server) one(ctx context.Context, name string, objectType kmipkit.ObjectType) (kmipkit.ID, error) {
	limited, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	found, err := s.find(limited, name, objectType)
	if err != nil && limited.Err() != nil && ctx.Err() == nil {
		return kmipkit.ID{}, fmt.Errorf("the search of the name %q took more than %v, and was left. Give the identifier of the object", name, longest)
	}
	if err != nil {
		return kmipkit.ID{}, err
	}
	what := "object"
	if objectType != 0 {
		what = objectType.String()
	}
	switch len(found) {
	case 0:
		return kmipkit.ID{}, fmt.Errorf("the server has no %s named %q", what, name)
	case 1:
		return found[0], nil
	}
	var some []string
	for _, id := range found[:min(len(found), 20)] {
		some = append(some, shown(id.Text))
	}
	if len(some) < len(found) {
		some = append(some, "...")
	}
	return kmipkit.ID{}, fmt.Errorf("the server has %d of %s named %q: %s. Give the identifier of the one wanted",
		len(found), what, name, strings.Join(some, ", "))
}

// settle activates the object if it must be Active and is not, and gives
// the attributes the server says it has then.
func (s *server) settle(ctx context.Context, id kmipkit.ID, activate bool, custom ...string) (*facts, error) {
	f, err := s.read(ctx, id, custom...)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("the server says it has no object %s", shown(id.Text))
	}
	id = f.id
	if !activate || f.state == kmipkit.StateActive {
		return f, nil
	}
	if f.state != 0 && f.state != kmipkit.StatePreActive {
		return nil, fmt.Errorf("the object %s is %s, and KMIP has no way back to Active", shown(id.Text), f.state)
	}
	if _, err := s.Activate(ctx, kmipkit.NewActivateRequest(id)); err != nil {
		return nil, err
	}
	if f, err = s.read(ctx, id, custom...); err == nil && f == nil {
		err = fmt.Errorf("the server says it has no object %s", shown(id.Text))
	}
	return f, err
}

// rename gives the object the name wanted in place of the one before, and
// leaves any other name it has.
func (s *server) rename(ctx context.Context, id kmipkit.ID, before, wanted string) error {
	f, err := s.read(ctx, id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("the server says it has no object %s", shown(id.Text))
	}
	id = f.id
	if slices.Contains(f.names, wanted) {
		return nil
	}
	if slices.Contains(f.names, before) {
		_, err = s.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(id, kmipkit.Name(wanted),
			kmipkit.WithReplacing(kmipkit.Name(before))))
		return err
	}
	_, err = s.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, kmipkit.Name(wanted)))
	return err
}

// recustom makes the custom attributes of the object the ones wanted: what
// was in before and is not wanted is deleted; one the provider never
// managed stays.
func (s *server) recustom(ctx context.Context, id kmipkit.ID, before, wanted map[string]string) error {
	keys := make([]string, 0, len(before)+len(wanted))
	for key := range before {
		keys = append(keys, key)
	}
	for key := range wanted {
		if _, both := before[key]; !both {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	f, err := s.read(ctx, id, keys...)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("the server says it has no object %s", shown(id.Text))
	}
	id = f.id
	for _, key := range keys {
		value, want := wanted[key]
		has, present := f.customValue(key)
		switch {
		case want && !present:
			_, err = s.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, customAttribute(key, value)))
		case want && has != value:
			_, err = s.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(id, customAttribute(key, value),
				kmipkit.WithReplacing(customAttribute(key, has))))
		case !want && present:
			_, err = s.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, customReference(key)))
		}
		if err != nil {
			return fmt.Errorf("the custom attribute %q: %w", key, err)
		}
	}
	return nil
}

// destroy revokes the object if it is Active and destroys it: nothing
// brings it back. An object already gone is no error.
func (s *server) destroy(ctx context.Context, id kmipkit.ID) error {
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: "destroyed by Terraform",
	}
	client, err := s.Acquire(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	id = asSent(client, id)
	_, err = client.Retire(ctx, id, reason.Item())
	if gone(err) && ofUnknownKind(client, id) {
		_, err = client.Retire(ctx, kmipkit.ReferenceID(id.Text), reason.Item())
	}
	if gone(err) {
		return nil
	}
	// INTEROP
	// Date:     2026-12-24
	// Server:   Utimaco ESKM 8.54.9
	// Change:   the error names the setting to try. The version is not changed
	//           nor the request sent again: whoever configures it decides.
	// Reason:   over KMIP 3.0 it denies Deactivate to every user, and over 2.1
	//           the same user may Revoke and Destroy (E10 of its page).
	// Standard: KMIP 3.0, 6.1.14, has Permission Denied among the errors of
	//           Deactivate; who may do it is for the server to say.
	// Tested:   TestDestroyRefusedOver30; docs/interop.md.
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonPermissionDenied &&
		client.Version() == kmipkit.Version30 {
		failure.Hint = strings.TrimSpace(failure.Hint + "\n\nThe connection speaks KMIP 3.0, and some servers let nobody do this " +
			"over it (Utimaco ESKM 8.54.9). Try `kmip_version = \"2.1\"` in the provider.")
	}
	return err
}

// gone says whether err is the server's answer that it has no such object.
func gone(err error) bool {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.ResultReason {
	case kmipkit.ResultReasonItemNotFound, kmipkit.ResultReasonObjectNotFound, kmipkit.ResultReasonObjectDestroyed:
		return true
	}
	return false
}

// arguments puts in a hint of the library the arguments of the provider in
// place of the fields of Options.
var arguments = strings.NewReplacer(
	"`Options.CAFile`", "`ca`", "`Options.CAPEM`", "`ca`",
	"`Options.CertificateFile`", "`cert`", "`Options.CertificatePEM`", "`cert`",
	"`Options.KeyFile`", "`key`", "`Options.KeyPEM`", "`key`", "`Options.KeyPassphrase`", "`key_passphrase`",
	"`Options.Host`", "`host`", "`Options.Port`", "`port`", "`Options.ServerName`", "`server_name`",
	"`Options.CipherList`", "`cipher_list`", "`Options.CipherSuites`", "`cipher_suites`", "`Options.Groups`", "`groups`",
	"`Options.SignatureAlgorithms`", "`signature_algorithms`", "`Options.CRLFile`", "`crl_file`",
	"`Options.MinimumTLSVersion`", "`minimum_tls_version`", "`Options.MaximumTLSVersion`", "`maximum_tls_version`",
	"`Options.HTTPS`", "`transport`", "`Options.Encoding`", "`transport`",
	"`Options.Versions`", "`kmip_version`", "`Options.Vendors`", "`vendors`", "`Options.Profile`", "`profile`",
	"`Options.Username`", "`username`", "`Options.Password`", "`password`",
	"`Options.PKCS12`", "`pkcs12`", "`Options.PKCS12Password`", "`pkcs12_password`",
	"`Options.HTTPSPath`", "`https_path`", "`Options.Connection`", "`connection`",
	"`Options.ConnectTimeout`", "`connect_timeout`", "`Options.ExchangeTimeout`", "`exchange_timeout`",
	"`Options.Timeout`", "`timeout`", "`Options.InsecureSkipVerification`", "`insecure`",
	"`Options.RequireSubjectAltName`", "`require_subject_alt_name`",
	"`Options.DisableTLSSessionReuse`", "`disable_tls_session_reuse`",
)

// explain is what an error says, with what may fix it.
func explain(err error) string {
	text := err.Error()
	var failure *kmipkit.Error
	if errors.As(err, &failure) {
		if detail := failure.Detail(); detail != "" {
			text += "\n" + detail
		}
		if failure.Hint != "" {
			text += "\n\n" + arguments.Replace(failure.Hint)
		}
	}
	return text
}

// fail adds an error of the library or of the server.
func fail(diagnostics *diag.Diagnostics, summary string, err error) {
	diagnostics.AddError(summary, explain(err))
}

// failMaking adds the error of a request that makes an object. If the
// server may have received it and its answer did not come, the object may be
// there, and nothing in the state says so.
func failMaking(diagnostics *diag.Diagnostics, summary string, err error) {
	var failure *kmipkit.Error
	if errors.As(err, &failure) && (failure.NothingWasSent || failure.Kind == kmipkit.StatusServer) {
		fail(diagnostics, summary, err)
		return
	}
	diagnostics.AddError(summary+", or its answer was lost", explain(err)+
		"\n\nThe request may have reached the server, which may have made the object: another apply would make a second one "+
		"with the same name. Look for it by its name on the server before. If it is there, adopt it with terraform import and the identifier name=NAME.")
}
