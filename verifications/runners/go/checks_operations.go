package main

// One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
// server says it does not support included. Those KMIP 3.0 adds are in
// checks_versions.go.
//
// The counterpart of verifications/runners/c/checks_operations.c and
// verifications/runners/rust/src/checks/operations.rs: the same checks, in the same
// order, with the same rows, variants and texts.

/*
#cgo pkg-config: libcrypto
#include <openssl/x509.h>

// X509_verify as it is: 1 if the signature is the key's, 0 if it is not,
// less if it could not be checked (local.c's lc_x509_verify gives only
// whether it is 1).
static int ops_x509_verify(X509 *certificate, EVP_PKEY *key)
{
    return X509_verify(certificate, key);
}
*/
import "C"

import (
	"bytes"
	gox509 "crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

// ---- What the checks of this file share ------------------------------------

// quotedList is a list of texts as Rust prints one for debugging: ["a", "b"].
func quotedList(list []string) string {
	var line strings.Builder
	line.WriteString("[")
	for i, each := range list {
		if i > 0 {
			line.WriteString(", ")
		}
		fmt.Fprintf(&line, "\"%s\"", each)
	}
	line.WriteString("]")
	return line.String()
}

// idsLine is the identifiers of a response as the Rust verifier prints
// them: [Id("a"), Id("b")].
func idsLine(ids []kmipkit.ID) string {
	var line strings.Builder
	line.WriteString("[")
	for i, id := range ids {
		if i > 0 {
			line.WriteString(", ")
		}
		fmt.Fprintf(&line, "Id(\"%s\")", id.Text)
	}
	line.WriteString("]")
	return line.String()
}

// onlyID reports whether the identifiers are this one and no other.
func onlyID(ids []kmipkit.ID, id string) bool {
	return len(ids) == 1 && ids[0].Text != "" && ids[0].Text == id
}

// maybeLine is an item that may be absent, as Rust prints an Option:
// Some(...) or None.
func maybeLine(item *kmipkit.Item) string {
	if item == nil {
		return "None"
	}
	return fmt.Sprintf("Some(%s)", itemLine(item))
}

// maybeEnum is an enumeration value that may be absent (0), the same way.
func maybeEnum(tag kmipkit.Tag, value uint32) string {
	if value == 0 {
		return "None"
	}
	return fmt.Sprintf("Some(%s)", enumName(tag, value))
}

// onlyItem reports whether the items are this one and no other.
func onlyItem(items []*kmipkit.Item, item *kmipkit.Item) bool {
	return len(items) == 1 && itemEqual(items[0], item)
}

// gcm is the parameters of AES in GCM.
func gcm() *kmipkit.Item {
	return kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeGCM, 0)
}

// gcmRandomIV is AES-GCM with an IV the server chooses: some servers refuse to
// choose the parameters, or the IV, without being asked.
func gcmRandomIV() *kmipkit.Item {
	parameters := modeParameters(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeGCM, 0)
	parameters.RandomIV = ptr(true)
	return makeParameters(&parameters)
}

// createAESNamed is Create: an AES key that Encrypts and Decrypts, with name
// ("": none) and one more attribute (nil: none). The attributes go in the
// order the Rust verifier sends them.
func (s *session) createAESNamed(bits int32, name string, extra *kmipkit.Item) (string, bool) {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits)
	if name != "" {
		attributes.AddName(name, 0)
	}
	attributes.Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	if extra != nil {
		attributes.Add(extra)
	}
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	}, created) {
		return "", false
	}
	s.track(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// query is Query with these functions.
func (s *session) query(step string, functions ...kmipkit.QueryFunction) (*kmipkit.QueryResponse, bool) {
	answer := &kmipkit.QueryResponse{}
	return answer, s.send(step, &kmipkit.QueryRequest{QueryFunctions: functions}, answer)
}

// ---- Discover Versions, Query, Ping, Log ----------------------------------------

// protocolVersionNumbers are the major and minor of a Protocol Version
// structure (0 if absent).
func protocolVersionNumbers(version *kmipkit.Item) (int32, int32) {
	major, _ := version.Child(kmipkit.TagProtocolVersionMajor).AsInteger()
	minor, _ := version.Child(kmipkit.TagProtocolVersionMinor).AsInteger()
	return major, minor
}

// protocolVersionLabel is "2.1" for a Protocol Version structure.
func protocolVersionLabel(version *kmipkit.Item) string {
	major, minor := protocolVersionNumbers(version)
	return fmt.Sprintf("%d.%d", major, minor)
}

func discoverWithoutList(s *session) bool {
	answer := &kmipkit.DiscoverVersionsResponse{}
	if !s.send("Discover Versions", &kmipkit.DiscoverVersionsRequest{}, answer) {
		return false
	}
	version := versionLabel(s.version())
	var listed []string
	among := false
	for _, each := range answer.ProtocolVersions {
		label := protocolVersionLabel(each)
		listed = append(listed, label)
		among = among || label == version
	}
	s.note("versions: %s", strings.Join(listed, ", "))
	return s.ensure(among, "%s is not among %s", version, quotedList(listed))
}

func discoverWithList(s *session) bool {
	// Every version the library speaks, the newest first.
	versions := make([]*kmipkit.Item, len(allVersions))
	for i := range allVersions {
		var major, minor int32
		_, _ = fmt.Sscanf(versionLabel(allVersions[len(allVersions)-1-i]), "%d.%d", &major, &minor)
		versions[i] = kmipkit.Structure(kmipkit.TagProtocolVersion,
			kmipkit.Integer(kmipkit.TagProtocolVersionMajor, major),
			kmipkit.Integer(kmipkit.TagProtocolVersionMinor, minor))
	}
	answer := &kmipkit.DiscoverVersionsResponse{}
	if !s.send("Discover Versions", &kmipkit.DiscoverVersionsRequest{ProtocolVersions: versions}, answer) {
		return false
	}
	all := &kmipkit.DiscoverVersionsResponse{}
	if !s.send("Discover Versions", &kmipkit.DiscoverVersionsRequest{}, all) {
		return false
	}
	// Those of the list the server also says it has without one.
	var shared []*kmipkit.Item
	for _, version := range all.ProtocolVersions {
		if _, ok := versionFromLabel(protocolVersionLabel(version)); ok {
			shared = append(shared, version)
		}
	}
	listed, expected := versionPairs(answer.ProtocolVersions), versionPairs(shared)
	return s.ensure(len(answer.ProtocolVersions) > 0 && listed == expected,
		"the server answered %s, expected the versions shared: %s", listed, expected)
}

// versionPairs is a list of Protocol Versions as Rust prints one of pairs:
// [(2, 1), (2, 0)].
func versionPairs(versions []*kmipkit.Item) string {
	pairs := make([]string, len(versions))
	for i, version := range versions {
		major, minor := protocolVersionNumbers(version)
		pairs[i] = fmt.Sprintf("(%d, %d)", major, minor)
	}
	return "[" + strings.Join(pairs, ", ") + "]"
}

func queryMain(s *session) bool {
	answer, ok := s.query("Query", kmipkit.QueryFunctionQueryOperations, kmipkit.QueryFunctionQueryObjects,
		kmipkit.QueryFunctionQueryServerInformation)
	if !ok {
		return false
	}
	var names []string
	for _, operation := range answer.Operations {
		names = append(names, enumName(kmipkit.TagOperation, uint32(operation)))
	}
	s.note("operations: %s", strings.Join(names, ", "))
	names = nil
	for _, objectType := range answer.ObjectTypes {
		names = append(names, enumName(kmipkit.TagObjectType, uint32(objectType)))
	}
	s.note("object types: %s", strings.Join(names, ", "))
	if answer.VendorIdentification != nil {
		s.note("vendor: Some(\"%s\")", *answer.VendorIdentification)
	} else {
		s.note("vendor: None")
	}
	return s.ensure(len(answer.Operations) > 0, "no operations") &&
		s.ensure(len(answer.ObjectTypes) > 0, "no object types") &&
		s.ensure(answer.ServerInformation != nil, "no Server Information")
}

// queryFunction is one of the other things Query can be asked, and the base
// object its answer carries ("": none of the catalogue).
type queryFunction struct {
	function   kmipkit.QueryFunction
	label      string
	baseObject string
}

var otherQueries = []queryFunction{
	{kmipkit.QueryFunctionQueryApplicationNamespaces, "Query Application Namespaces", ""},
	{kmipkit.QueryFunctionQueryExtensionList, "Query Extension List", "Extension Information"},
	{kmipkit.QueryFunctionQueryExtensionMap, "Query Extension Map", "Extension Information"},
	{kmipkit.QueryFunctionQueryAttestationTypes, "Query Attestation Types", ""},
	{kmipkit.QueryFunctionQueryRNGs, "Query RNGs", "RNG Parameters"},
	{kmipkit.QueryFunctionQueryValidations, "Query Validations", "Validation Information"},
	{kmipkit.QueryFunctionQueryProfiles, "Query Profiles", "Profile Information"},
	{kmipkit.QueryFunctionQueryCapabilities, "Query Capabilities", "Capability Information"},
	{kmipkit.QueryFunctionQueryClientRegistrationMethods, "Query Client Registration Methods", ""},
	{kmipkit.QueryFunctionQueryDefaultsInformation, "Query Defaults Information", ""},
	{kmipkit.QueryFunctionQueryStorageProtectionMasks, "Query Storage Protection Masks", ""},
}

func queryOther(asked queryFunction) checkBody {
	return func(s *session) bool {
		_, ok := s.query("Query", asked.function)
		return ok
	}
}

func queryBaseObject(asked queryFunction) checkBody {
	return func(s *session) bool {
		answer, ok := s.query("Query", asked.function)
		if !ok {
			return false
		}
		var count int
		switch asked.function {
		case kmipkit.QueryFunctionQueryExtensionList, kmipkit.QueryFunctionQueryExtensionMap:
			count = len(answer.ExtensionInformation)
		case kmipkit.QueryFunctionQueryRNGs:
			count = len(answer.RNGParameters)
		case kmipkit.QueryFunctionQueryValidations:
			count = len(answer.ValidationInformation)
		case kmipkit.QueryFunctionQueryProfiles:
			count = len(answer.ProfileInformation)
		default:
			count = len(answer.CapabilityInformation)
		}
		if count == 0 {
			// It has none to tell of, which is an answer.
			return s.failNotRun("the server offers no " + asked.baseObject)
		}
		return true
	}
}

func pingPlain(s *session) bool {
	return s.send("Ping", &kmipkit.PingRequest{}, &kmipkit.PingResponse{})
}

func logMessage(s *session) bool {
	return s.send("Log", &kmipkit.LogRequest{LogMessage: "kmipkit-interop: a line for the server's log"},
		&kmipkit.LogResponse{})
}

func discovery(s *session) {
	// [operations/discover-versions/without-a-list]
	// The server says every version it has, and that of this connection is one of them.
	// KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DiscoverVersions"/>
	//   <RequestPayload/>
	s.check(areaOperation, "Discover Versions", "without a list",
		"Discover Versions with no Protocol Version", discoverWithoutList)
	// [operations/discover-versions/with-the-client-s-list]
	// Asked for three versions, the server answers with those of the three that it has, in its
	// order of preference, and no other.
	// KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DiscoverVersions"/>
	//   <RequestPayload>
	//     <ProtocolVersion>
	//       <ProtocolVersionMajor type="Integer" value="3"/>
	//       <ProtocolVersionMinor type="Integer" value="0"/>
	//     </ProtocolVersion>
	//     <ProtocolVersion>
	//       <ProtocolVersionMajor type="Integer" value="2"/>
	//       <ProtocolVersionMinor type="Integer" value="1"/>
	//     </ProtocolVersion>
	//     <ProtocolVersion>
	//       <ProtocolVersionMajor type="Integer" value="2"/>
	//       <ProtocolVersionMinor type="Integer" value="0"/>
	//     </ProtocolVersion>
	//   </RequestPayload>
	s.check(areaOperation, "Discover Versions", "with the client's list",
		"Discover Versions with Protocol Version 3.0, 2.1, 2.0", discoverWithList)

	// [operations/query/operations-objects-server]
	// The server says its operations, its types of object and who it is: none of the three may be
	// missing.
	// It makes 2 checks: Query | Server Information.
	// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
	// 7.37 in 2.1, 7.38 in 3.0).
	// It sends, in KMIP 2.1, for Query:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryOperations"/>
	//     <QueryFunction type="Enumeration" value="QueryObjects"/>
	//     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//   </RequestPayload>
	s.check(areaOperation, "Query", "operations, objects, server information",
		"Query with Query Operations, Query Objects, Query Server Information", queryMain)
	s.also(areaBaseObject, "Server Information")

	for _, asked := range otherQueries {
		sent := fmt.Sprintf("Query with %s", asked.label)
		// The operation works when the server answers; the base object
		// counts as supported only if the answer carries it.
		// [operations/query/other-functions]
		// The server answers each of the other functions of Query. What it answers is looked at in
		// the base objects.
		// It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension
		// Map | Query Attestation Types | and more.
		// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
		// It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
		// QueryFunction):
		//   <Operation type="Enumeration" value="Query"/>
		//   <RequestPayload>
		//     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
		//   </RequestPayload>
		s.check(areaOperation, "Query", asked.label, sent, queryOther(asked))
		if asked.baseObject != "" {
			// [base-objects/of-query]
			// The answer to that function has the structure it asks for. One of a server that has
			// nothing to tell of is not run, and is no failure.
			// It makes 6 checks: Extension Information: returned by Query Extension List |
			// Extension Information: returned by Query Extension Map | RNG Parameters: returned by
			// Query RNGs | Validation Information: returned by Query Validations | and more.
			// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
			// It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
			//   <Operation type="Enumeration" value="Query"/>
			//   <RequestPayload>
			//     <QueryFunction type="Enumeration" value="QueryRNGs"/>
			//   </RequestPayload>
			s.check(areaBaseObject, asked.baseObject, fmt.Sprintf("returned by %s", asked.label), sent,
				queryBaseObject(asked))
		}
	}

	// [operations/ping/plain]
	// The server answers a request that has nothing in it.
	// KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Ping"/>
	//   <RequestPayload/>
	s.check(areaOperation, "Ping", "plain", "Ping", pingPlain)
	// [operations/log/a-message]
	// The server takes a line for its log.
	// KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Log"/>
	//   <RequestPayload>
	//     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
	//   </RequestPayload>
	s.check(areaOperation, "Log", "a message", "Log with a Log Message", logMessage)
}

// ---- Create, Activate, Revoke, Destroy, Locate, Check ----------------------------

func createAES256(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	key, ok := s.getBytes(id)
	if !ok {
		return false
	}
	if !s.ensure(len(key) == 32, "the key has %d bytes", len(key)) {
		return false
	}
	return s.expectState(id, kmipkit.StatePreActive)
}

// getRevoked is Get of a key that was revoked with reason, which leaves it
// in state.
func getRevoked(reason kmipkit.RevocationReasonCode, state kmipkit.State) checkBody {
	return func(s *session) bool {
		id, ok := s.activeAES(256, cipherUsage)
		stop := func() bool { return s.revoke(id, reason) }
		if state == kmipkit.StateDeactivated && s.version() >= kmipkit.Version30 {
			stop = func() bool { return s.deactivate(id, nil) }
		}
		if !ok || !stop() || !s.expectState(id, state) {
			return false
		}
		key, ok := s.getBytes(id)
		if !ok {
			return false
		}
		return s.ensure(len(key) == 32, "the key has %d bytes", len(key))
	}
}

func activatePreActive(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	return ok && s.activate(id) && s.expectState(id, kmipkit.StateActive)
}

func revokeCessation(s *session) bool {
	id, ok := s.activeAES(256, cipherUsage)
	state := kmipkit.StateDeactivated
	if s.version() >= kmipkit.Version30 {
		state = kmipkit.StateCompromised // 6.1.51: whatever the reason is
	}
	return ok && s.revoke(id, kmipkit.RevocationReasonCodeCessationOfOperation) &&
		s.expectState(id, state)
}

func revokeCompromiseDate(s *session) bool {
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	// The reason alone, with no message.
	reason := kmipkit.Structure(kmipkit.TagRevocationReason,
		kmipkit.Enumeration(kmipkit.TagRevocationReasonCode, kmipkit.RevocationReasonCodeKeyCompromise))
	if !s.send("Revoke", &kmipkit.RevokeRequest{
		UniqueIdentifier:         kmipkit.TextID(id),
		RevocationReason:         reason,
		CompromiseOccurrenceDate: ptr[int64](1700000000),
	}, &kmipkit.RevokeResponse{}) {
		return false
	}
	return s.expectState(id, kmipkit.StateCompromised)
}

// destroy is Destroy.
func (s *session) destroy(id string) bool {
	return s.send("Destroy", &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.DestroyResponse{})
}

func destroyPreActive(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	// Without this, a server that refuses every Get would pass.
	if _, ok := s.getBytes(id); !ok || !s.destroy(id) {
		return false
	}
	if _, ok := s.get(id); ok {
		return s.failWrong("Get returns the key after Destroy")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("Get after Destroy: %s", s.refusalReason())
	s.forgive()

	if state, ok := s.state(id); ok {
		return s.ensure(state == kmipkit.StateDestroyed, "the State after Destroy is %s",
			enumName(kmipkit.TagState, uint32(state)))
	}
	// A server may forget a destroyed object altogether, and says so.
	if !s.wasGone() {
		return false
	}
	s.note("Get Attributes after Destroy: %s", s.refusalReason())
	s.forgive()
	return true
}

func destroyActive(s *session) bool {
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	if s.destroy(id) {
		return s.failWrong("an Active key was destroyed")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("refused with %s", s.refusalReason())
	s.forgive()
	return true
}

// locate is Locate: the objects that have these attributes.
func (s *session) locate(attributes *kmipkit.Attributes, maximumItems, offsetItems *int32) (*kmipkit.LocateResponse, bool) {
	found := &kmipkit.LocateResponse{}
	return found, s.send("Locate", &kmipkit.LocateRequest{
		MaximumItems: maximumItems,
		OffsetItems:  offsetItems,
		Attributes:   attributes,
	}, found)
}

// named is a list of attributes that starts with this Name.
func named(name string) *kmipkit.Attributes {
	return kmipkit.NewAttributes().AddName(name, 0)
}

func locateByName(s *session) bool {
	name := s.newName()
	id, ok := s.createAESNamed(128, name, nil)
	if !ok {
		return false
	}
	found, ok := s.locate(named(name), nil, nil)
	if !ok {
		return false
	}
	return s.ensure(onlyID(found.UniqueIdentifiers, id), "Locate found %s, expected [%s]",
		idsLine(found.UniqueIdentifiers), id)
}

func locateBySeveral(s *session) bool {
	name := s.newName()
	id, ok := s.createAESNamed(192, name, nil)
	if !ok {
		return false
	}
	all := named(name).
		AddEnumeration(kmipkit.TagObjectType, uint32(kmipkit.ObjectTypeSymmetricKey)).
		AddEnumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 192)
	found, ok := s.locate(all, nil, nil)
	if !ok {
		return false
	}
	if !s.ensure(onlyID(found.UniqueIdentifiers, id), "Locate found %s, expected [%s]",
		idsLine(found.UniqueIdentifiers), id) {
		return false
	}
	for _, other := range []*kmipkit.Item{
		kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSecretData),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmTripleDES),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256),
	} {
		line := itemLine(other)
		none, ok := s.locate(named(name).Add(other), nil, nil)
		if !ok || !s.ensure(len(none.UniqueIdentifiers) == 0, "Locate with %s still found %s", line,
			idsLine(none.UniqueIdentifiers)) {
			return false
		}
	}
	return true
}

// sameIDs reports whether the two lists have the same identifiers, in any
// order.
func sameIDs(found, expected []kmipkit.ID) bool {
	if len(found) != len(expected) {
		return false
	}
	for _, each := range expected {
		if !slices.ContainsFunc(found, func(id kmipkit.ID) bool { return id.Text == each.Text }) {
			return false
		}
	}
	return true
}

func locatePages(s *session) bool {
	// What marks the three keys is an attribute a client makes up and every
	// version has. An Object Group, which this used, is on some servers a
	// group somebody has to create first.
	namespace := s.newName()
	group := func() *kmipkit.Item {
		return kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
			kmipkit.Text(kmipkit.TagApplicationNamespace, namespace),
			kmipkit.Text(kmipkit.TagApplicationData, "paging"))
	}
	var ids []kmipkit.ID
	for range 3 {
		id, ok := s.createAESNamed(128, "", group())
		if !ok {
			return false
		}
		ids = append(ids, kmipkit.TextID(id))
	}
	byGroup := kmipkit.NewAttributes().Add(group())

	all, ok := s.locate(byGroup, nil, nil)
	if !ok {
		return false
	}
	if !s.ensure(sameIDs(all.UniqueIdentifiers, ids), "Locate (the attribute) found %s, expected %s",
		idsLine(all.UniqueIdentifiers), idsLine(ids)) {
		return false
	}
	first, ok := s.locate(byGroup, ptr[int32](2), nil)
	if !ok {
		return false
	}
	if !s.ensure(len(first.UniqueIdentifiers) == 2, "Maximum Items 2 returned %d", len(first.UniqueIdentifiers)) {
		return false
	}
	if first.LocatedItems != nil {
		s.note("Located Items: Some(%d)", *first.LocatedItems)
	} else {
		s.note("Located Items: None")
	}
	rest, ok := s.locate(byGroup, ptr[int32](2), ptr[int32](2))
	if !ok {
		return false
	}
	if !s.ensure(len(rest.UniqueIdentifiers) == 1, "Offset Items 2 returned %d", len(rest.UniqueIdentifiers)) {
		return false
	}
	pages := slices.Concat(first.UniqueIdentifiers, rest.UniqueIdentifiers)
	return s.ensure(sameIDs(pages, ids), "the two pages are %s, expected %s", idsLine(pages), idsLine(ids))
}

func locateServerLimit(s *session) bool {
	all, ok := s.locate(kmipkit.NewAttributes(), nil, nil)
	if !ok {
		return false
	}
	returned := len(all.UniqueIdentifiers)
	if all.LocatedItems == nil {
		s.note("%d identifiers, without Located Items: a limit of the server cannot be seen", returned)
		return true
	}
	located := int(*all.LocatedItems)
	if !s.ensure(located >= 0, "Located Items is %d", located) || !s.ensure(located >= returned, "Located Items is %d, and %d identifiers came back", located, returned) {
		return false
	}
	if located == returned {
		s.note("every object came back: %d", returned)
		return true
	}
	s.note("without Maximum Items the server returns %d of %d (Located Items)", returned, located)
	next, ok := s.locate(kmipkit.NewAttributes(), nil, ptr(int32(returned)))
	if !ok {
		return false
	}
	if !s.ensure(len(next.UniqueIdentifiers) > 0, "Offset Items %d returned nothing, of %d", returned, located) {
		return false
	}
	first := map[string]bool{}
	for _, id := range all.UniqueIdentifiers {
		first[id.Text] = true
	}
	repeated := false
	for _, id := range next.UniqueIdentifiers {
		repeated = repeated || (id.Text != "" && first[id.Text])
	}
	return s.ensure(!repeated, "Offset Items returned identifiers of the first answer")
}

func locateByState(s *session) bool {
	name := s.newName()
	id, ok := s.createAESNamed(128, name, nil)
	if !ok || !s.activate(id) {
		return false
	}
	inActive := named(name).AddEnumeration(kmipkit.TagState, uint32(kmipkit.StateActive))
	active, ok := s.locate(inActive, nil, nil)
	if !ok {
		return false
	}
	if !s.ensure(onlyID(active.UniqueIdentifiers, id), "Locate (Active) found %s",
		idsLine(active.UniqueIdentifiers)) {
		return false
	}
	inPreActive := named(name).AddEnumeration(kmipkit.TagState, uint32(kmipkit.StatePreActive))
	pre, ok := s.locate(inPreActive, nil, nil)
	if !ok {
		return false
	}
	return s.ensure(len(pre.UniqueIdentifiers) == 0, "Locate (Pre-Active) found %s",
		idsLine(pre.UniqueIdentifiers))
}

func checkUsageMask(s *session) bool {
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	request := &kmipkit.CheckRequest{
		UniqueIdentifier:       kmipkit.TextID(id),
		CryptographicUsageMask: ptr(kmipkit.CryptographicUsageMaskEncrypt),
	}
	allowed := &kmipkit.CheckResponse{}
	if !s.send("Check", request, allowed) {
		return false
	}
	answered := allowed.UniqueIdentifier.Text
	if !s.ensure(answered != "" && answered == id, "Check answered for %s", answered) {
		return false
	}
	// KMIP 2.1 §6.1.8: if the client may not use the object so, the server
	// does not return the Unique Identifier, and returns the attribute that
	// caused the denial.
	request.CryptographicUsageMask = ptr(kmipkit.CryptographicUsageMaskSign)
	answer := &kmipkit.CheckResponse{}
	if s.send("Check", request, answer) {
		if answer.CryptographicUsageMask != nil {
			s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some(%s)",
				answer.CryptographicUsageMask.String())
		} else {
			s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None")
		}
		return s.ensure(answer.UniqueIdentifier.Text == "" && answer.CryptographicUsageMask != nil,
			"Check allows Sign on a key that cannot sign")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("Check (Sign) refused with %s", s.refusalReason())
	s.forgive()
	return true
}

func lifeCycle(s *session) {
	// [operations/create/aes-256-symmetric-key]
	// The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
	// Activation Date was asked for.
	// KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Create", "AES-256 symmetric key",
		"Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
		createAES256)

	// [operations/get/a-deactivated-key]
	// The server still gives a key that is Deactivated: somebody may have to decrypt what it
	// encrypted.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get", "a Deactivated key",
		"Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
		getRevoked(kmipkit.RevocationReasonCodeCessationOfOperation, kmipkit.StateDeactivated))
	// [operations/get/a-compromised-key]
	// The server still gives a key that is Compromised: somebody may have to decrypt what it
	// encrypted.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
		getRevoked(kmipkit.RevocationReasonCodeKeyCompromise, kmipkit.StateCompromised))

	// [operations/activate/a-pre-active-key]
	// A key that is Pre-Active is Active after it.
	// KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Activate"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
		activatePreActive)

	// [operations/revoke/cessation-of-operation]
	// An Active key that is revoked because it is no longer used stops being Active: it is
	// Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
	// KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0
	// and 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Revoke"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <RevocationReason>
	//       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
	//       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
	//     </RevocationReason>
	//   </RequestPayload>
	s.check(areaOperation, "Revoke", "Cessation of Operation",
		"Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)", revokeCessation)
	// [operations/revoke/key-compromise-with-a-compromise]
	// An Active key that is revoked because somebody else may have it is Compromised, and the
	// server takes the date since when.
	// KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date
	// (4.11); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Revoke"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <RevocationReason>
	//       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
	//     </RevocationReason>
	//     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
	//   </RequestPayload>
	s.check(areaOperation, "Revoke", "Key Compromise with a Compromise Occurrence Date",
		"Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes "+
			"(State)",
		revokeCompromiseDate)

	// [operations/destroy/a-pre-active-key]
	// After it, Get of the key fails; if the server still has its record, the State is Destroyed.
	// KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Destroy"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Destroy", "a Pre-Active key",
		"Create; Get; Destroy; Get (must fail); Get Attributes (State)", destroyPreActive)
	// [operations/destroy/an-active-key-is-refused]
	// An Active key cannot be destroyed: the server refuses. That is what passes.
	// KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Destroy"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
		destroyActive)

	// [operations/locate/by-name]
	// Locate by a Name gives the one object that has it.
	// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Locate", "by Name", "Create with a Name; Locate (Name)", locateByName)
	// [operations/locate/by-several-attributes]
	// Every attribute has to match: Locate finds the key by four of them, and nothing when any of
	// the last three has another value.
	// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ObjectType type="Enumeration" value="SymmetricKey"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="192"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Locate", "by several attributes",
		"Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); "+
			"Locate (Name and another value of each of the other three in turn, which must find "+
			"nothing)",
		locateBySeveral)
	// [operations/locate/maximum-items-and-offset-items]
	// Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
	// the three.
	// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <MaximumItems type="Integer" value="2"/>
	//     <Attributes>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="$NAME_0"/>
	//         <ApplicationData type="TextString" value="paging"/>
	//       </ApplicationSpecificInformation>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Locate", "Maximum Items and Offset Items",
		"Create three keys with one Application Specific Information; Locate (the attribute) "+
			"with Maximum Items 2, then Offset Items 2",
		locatePages)
	// [operations/locate/without-maximum-items-the-server-s]
	// A server that gives fewer objects than it says it found gives others from the Offset Items
	// on. Located Items is never less than what it gave.
	// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes/>
	//   </RequestPayload>
	s.check(areaOperation, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
		"Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate "+
			"again with Offset Items",
		locateServerLimit)
	// [operations/locate/by-state]
	// An Active key is found by its Name and the State Active, and not by the State Pre-Active.
	// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
	// 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <State type="Enumeration" value="Active"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Locate", "by State",
		"Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)", locateByState)

	// [operations/check/cryptographic-usage-mask]
	// A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
	// mask that is not met and no identifier.
	// KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Check"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicUsageMask type="Integer" value="Encrypt"/>
	//   </RequestPayload>
	s.check(areaOperation, "Check", "Cryptographic Usage Mask",
		"Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or "+
			"return a mask and no Unique Identifier)",
		checkUsageMask)
}

// ---- Register, Get, Export, Import ------------------------------------------------

func registerAES256(s *session) bool {
	material := kitBytes(1, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	got, ok := s.getBytes(id)
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(got, material), "Get returned other key material")
}

// Whether a response is read tolerantly.
const (
	asTheLibraryReads = false
	tolerant          = true
)

// exportSymmetric is Export of a symmetric key with its attributes, the
// response read tolerantly or not.
func exportSymmetric(tolerantly bool) checkBody {
	return func(s *session) bool {
		material := kitBytes(2, 32)
		id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
		if !ok {
			return false
		}
		request := &kmipkit.ExportRequest{UniqueIdentifier: kmipkit.TextID(id)}
		var object *kmipkit.Item
		var attributes []*kmipkit.Item
		if tolerantly {
			out, ok := s.export(request)
			if !ok {
				return false
			}
			object = out.object
			attributes = out.attributes
		} else {
			answer := &kmipkit.ExportResponse{}
			if !s.send("Export", request, answer) {
				return false
			}
			object = answer.Object
			attributes = attributeArray(answer.Attributes)
		}
		key, ok := s.keyBytes(object)
		if !s.ensure(ok && bytesEqual(key, material), "Export returned %s", describe(object)) {
			return false
		}
		expected := []kmipkit.Tag{
			kmipkit.TagState,
			kmipkit.TagCryptographicAlgorithm,
			kmipkit.TagCryptographicLength,
			kmipkit.TagCryptographicUsageMask,
			kmipkit.TagName,
		}
		var missing []string
		for _, tag := range expected {
			if itemsGet(attributes, tag) == nil {
				missing = append(missing, tagLabel(tag))
			}
		}
		return s.ensure(len(missing) == 0, "the exported attributes lack %s", strings.Join(missing, ", "))
	}
}

// importObject is Import: stores object under the identifier id.
func (s *session) importObject(step, id string, object *kmipkit.Item, attributes *kmipkit.Attributes,
	replaceExisting *bool) (string, bool) {
	imported := &kmipkit.ImportResponse{}
	if !s.send(step, &kmipkit.ImportRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		ObjectType:       kitObjectType(object),
		ReplaceExisting:  replaceExisting,
		Attributes:       attributes,
		Object:           object,
	}, imported) {
		return "", false
	}
	return imported.UniqueIdentifier.Text, true
}

func importExported(s *session) bool {
	material := kitBytes(3, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	out, ok := s.export(&kmipkit.ExportRequest{UniqueIdentifier: kmipkit.TextID(id)})
	if !ok {
		return false
	}
	newID := s.newName()
	// The attributes that describe the object, not the ones that identify
	// the original.
	attributes := kmipkit.NewAttributes()
	for _, attribute := range out.attributes {
		switch attribute.Tag {
		case kmipkit.TagCryptographicAlgorithm, kmipkit.TagCryptographicLength,
			kmipkit.TagCryptographicUsageMask, kmipkit.TagState, kmipkit.TagActivationDate:
			attributes.Add(attribute.Clone())
		}
	}
	stored, ok := s.importObject("Import", newID, out.object, attributes, nil)
	if !ok {
		return false
	}
	s.track(stored)
	if !s.ensure(stored != "" && stored == newID, "Import stored the object as %s instead of %s", stored,
		newID) {
		return false
	}
	got, ok := s.getBytes(stored)
	if !ok {
		return false
	}
	if !s.ensure(bytesEqual(got, material), "Get returned other key material") {
		return false
	}
	return s.expectState(stored, kmipkit.StateActive)
}

// seededKey is an AES-256 key whose bytes come from seed.
func seededKey(seed byte) *kmipkit.Item {
	return kitSymmetricKey(kitBytes(seed, 32), kmipkit.CryptographicAlgorithmAES, 256)
}

// aes256Attributes are the attributes to import or make an AES-256 key with.
func aes256Attributes() *kmipkit.Attributes {
	return kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage)
}

// alternativeName is what marks an object as that of another server
// (docs/transfer.md).
func alternativeName(value string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagAlternativeName,
		kmipkit.Text(kmipkit.TagAlternativeNameValue, value),
		kmipkit.Enumeration(kmipkit.TagAlternativeNameType, kmipkit.AlternativeNameTypeUninterpretedTextString))
}

// kept is whether the object has these attributes as they were given.
func (s *session) kept(step, id string, given []*kmipkit.Item) bool {
	var tags []kmipkit.Tag
	for _, each := range given {
		tags = append(tags, each.Tag)
	}
	found, ok := s.attributes(id, tags...)
	if !ok {
		return false
	}
	var lost []string
	for _, each := range given {
		if !itemsContain(found, each) {
			lost = append(lost, tagLabel(each.Tag))
		}
	}
	return s.ensure(len(lost) == 0, "%s did not keep %s", step, strings.Join(lost, ", "))
}

func importOfAnotherServer(s *session) bool {
	newID := s.newName()
	given := []*kmipkit.Item{
		kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateDeactivated),
		kmipkit.DateTime(kmipkit.TagInitialDate, time.Unix(1_500_000_000, 0)),
		kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(1_500_000_100, 0)),
		kmipkit.DateTime(kmipkit.TagDeactivationDate, time.Unix(1_600_000_000, 0)),
		alternativeName(s.newName()),
	}
	stored, ok := s.importObject("Import", newID, seededKey(6), aes256Attributes().Add(given...), nil)
	if !ok {
		return false
	}
	s.track(stored)
	return s.kept("Import", stored, given)
}

func registerOfAnotherServer(s *session) bool {
	mark := alternativeName(s.newName())
	given := []*kmipkit.Item{
		kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(1_500_000_100, 0)),
		kmipkit.DateTime(kmipkit.TagOriginalCreationDate, time.Unix(1_500_000_000, 0)),
		mark,
	}
	id, ok := s.register(seededKey(7), aes256Attributes().Add(given...))
	if !ok || !s.kept("Register", id, given) {
		return false
	}
	found, ok := s.locate(kmipkit.NewAttributes().Add(mark), nil, nil)
	if !ok {
		return false
	}
	// Others found with it are the fault of Locate, whose own checks say so.
	there := slices.ContainsFunc(found.UniqueIdentifiers, func(each kmipkit.ID) bool { return each.Text == id })
	return s.ensure(there, "Locate did not find [%s]", id)
}

func importReplaceExisting(s *session) bool {
	newID := s.newName()
	first, ok := s.importObject("Import", newID, seededKey(4), aes256Attributes(), nil)
	if !ok {
		return false
	}
	s.track(first)
	if _, ok := s.importObject("Import again without Replace Existing", newID, seededKey(5),
		aes256Attributes(), nil); ok {
		return s.failWrong("Import over an existing identifier without Replace Existing succeeded")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("a second Import without Replace Existing: %s", s.refusalReason())
	s.forgive()

	if _, ok := s.importObject("Import with Replace Existing", newID, seededKey(5), aes256Attributes(),
		ptr(true)); !ok {
		return false
	}
	got, ok := s.getBytes(first)
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(got, kitBytes(5, 32)), "Get returned the material of the first Import")
}

func storing(s *session) {
	// [operations/register/aes-256-symmetric-key]
	// Get gives the same bytes that were registered.
	// It makes 4 checks: Register | Get | Key Block | Key Value.
	// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
	// It sends, in KMIP 2.1, for Register:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Register", "AES-256 symmetric key",
		"Register (Symmetric Key, Raw key block); Get", registerAES256)
	s.also(areaOperation, "Get")
	s.also(areaBaseObject, "Key Block")
	s.also(areaBaseObject, "Key Value")

	// Cosmian KMS sends Short Unique Identifier as a Text String, which the
	// library rejects; the second variant reads the response accepting it,
	// to check the rest.
	// [operations/export/attributes]
	// Export gives the bytes of the key and its attributes. The second check takes a Short Unique
	// Identifier that comes as text, which KMIP does not say, so that the rest can be read.
	// It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
	// key with its attributes, accepting a Text String as Short Unique Identifier.
	// KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
	// 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
	//   <Operation type="Enumeration" value="Export"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Export", "a symmetric key with its attributes, as the library reads it",
		"Register (AES-256); Activate; Export", exportSymmetric(asTheLibraryReads))
	// [operations/export/attributes]
	// Export gives the bytes of the key and its attributes. The second check takes a Short Unique
	// Identifier that comes as text, which KMIP does not say, so that the rest can be read.
	// It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
	// key with its attributes, accepting a Text String as Short Unique Identifier.
	// KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
	// 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
	//   <Operation type="Enumeration" value="Export"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Export",
		"a symmetric key with its attributes, accepting a Text String as Short Unique "+
			"Identifier",
		"Register (AES-256); Activate; Export", exportSymmetric(tolerant))

	// [operations/import/what-export-returned-under-a-new]
	// What Export gave can be imported under an identifier that the client chooses: the new object
	// has the same bytes, and is Active as the first.
	// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
	// 6.1.24 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Import"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <State type="Enumeration" value="Active"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ActivationDate type="DateTime" value="$NOW"/>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Import", "what Export returned, under a new identifier",
		"Register; Export (read accepting a Text String as Short Unique Identifier); Import "+
			"(new Unique Identifier, the exported object and attributes); Get; Get Attributes",
		importExported)
	// [operations/import/replace-existing]
	// A second Import over the same identifier is refused without Replace Existing, and with it the
	// object has the new bytes.
	// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Import"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <ReplaceExisting type="Boolean" value="true"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Import", "Replace Existing",
		"Import (new identifier); Import again with Replace Existing and other material; Get",
		importReplaceExisting)
	// What moving the keys of a server to another needs (docs/transfer.md).
	// [operations/import/a-deactivated-key-of-another-server]
	// The server keeps the State and the dates that the key had in the server it comes from, and
	// its Alternative Name.
	// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
	// 4.67 in 3.0); Alternative Name (4.2).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Import"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <State type="Enumeration" value="Deactivated"/>
	//       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
	//       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
	//       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
	//       <AlternativeName>
	//         <AlternativeNameValue type="TextString" value="$NAME_1"/>
	//         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
	//       </AlternativeName>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Import", "a Deactivated key of another server, with its dates",
		"Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; "+
			"Alternative Name); Get Attributes",
		importOfAnotherServer)
	// [operations/register/a-key-of-another-server-with-its]
	// The server keeps an Activation Date in the past, the Original Creation Date and the
	// Alternative Name, and Locate finds the key by the last one.
	// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
	// 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
	//       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
	//       <AlternativeName>
	//         <AlternativeNameValue type="TextString" value="$NAME_0"/>
	//         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
	//       </AlternativeName>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_1"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Register", "a key of another server, with its dates and an Alternative Name",
		"Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); "+
			"Get Attributes; Locate (Alternative Name)",
		registerOfAnotherServer)
}

// ---- Attribute operations -----------------------------------------------------------

func getNamedAttributes(s *session) bool {
	name := s.newName()
	id, ok := s.createAESNamed(256, name, nil)
	if !ok {
		return false
	}
	wanted := []kmipkit.Tag{
		kmipkit.TagState,
		kmipkit.TagCryptographicAlgorithm,
		kmipkit.TagCryptographicLength,
		kmipkit.TagCryptographicUsageMask,
		kmipkit.TagName,
		kmipkit.TagObjectType,
	}
	found, ok := s.attributes(id, wanted...)
	if !ok {
		return false
	}
	expected := []*kmipkit.Item{
		kmipkit.Enumeration(kmipkit.TagState, kmipkit.StatePreActive),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256),
		kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage),
		makeName(name),
		kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey),
	}
	for _, each := range expected {
		if !s.ensure(itemsContain(found, each), "%s is not among %s", itemLine(each), itemsLine(found)) {
			return false
		}
	}
	return s.ensure(len(found) == len(wanted), "asked for %d attributes, received %d: %s", len(wanted),
		len(found), itemsLine(found))
}

// getAllAttributes is Get Attributes of every attribute, the response read
// tolerantly or not.
func getAllAttributes(tolerantly bool) checkBody {
	return func(s *session) bool {
		id, ok := s.createAES(256, cipherUsage)
		if !ok {
			return false
		}
		var found []*kmipkit.Item
		if tolerantly {
			found, ok = s.allAttributes(id)
		} else {
			found, ok = s.attributes(id)
		}
		if !ok {
			return false
		}
		// What is not an attribute of KMIP is, here, what has no name in the
		// specification: the binding gives every attribute as an item, the
		// ones the Rust library keeps as Attribute::Other included.
		var names, others []string
		for _, attribute := range found {
			names = append(names, tagLabel(attribute.Tag))
			if !tagDefined(attribute.Tag) {
				others = append(others, tagLabel(attribute.Tag))
			}
		}
		s.note("attributes: %s", strings.Join(names, ", "))
		if len(others) > 0 {
			s.note("not KMIP attributes: %s", strings.Join(others, ", "))
		}
		return s.ensure(itemsGet(found, kmipkit.TagState) != nil, "no State among %s", quotedList(names))
	}
}

func getAttributeList(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	list := &kmipkit.GetAttributeListResponse{}
	if !s.send("Get Attribute List", &kmipkit.GetAttributeListRequest{UniqueIdentifier: kmipkit.TextID(id)},
		list) {
		return false
	}
	// An Attribute Reference is the tag of a standard attribute, or a
	// structure naming a vendor's.
	var names []string
	for _, reference := range list.AttributeReferences {
		if tag, ok := reference.AsEnumeration(); ok {
			names = append(names, tagLabel(kmipkit.Tag(tag)))
		} else {
			vendor, _ := childText(reference, kmipkit.TagVendorIdentification)
			attribute, _ := childText(reference, kmipkit.TagAttributeName)
			names = append(names, fmt.Sprintf("%s:%s", vendor, attribute))
		}
	}
	s.note("attributes: %s", strings.Join(names, ", "))
	debug := quotedList(names)
	expected := []kmipkit.Tag{kmipkit.TagState, kmipkit.TagCryptographicAlgorithm, kmipkit.TagName}
	for _, wanted := range expected {
		listed := false
		for _, reference := range list.AttributeReferences {
			tag, ok := reference.AsEnumeration()
			listed = listed || (ok && kmipkit.Tag(tag) == wanted)
		}
		if !s.ensure(listed, "%s is not in the list %s", tagLabel(wanted), debug) {
			return false
		}
	}
	return true
}

// addAttribute is Add Attribute.
func (s *session) addAttribute(id string, attribute *kmipkit.Item) bool {
	return s.send("Add Attribute", &kmipkit.AddAttributeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		NewAttribute:     attribute,
	}, &kmipkit.AddAttributeResponse{})
}

// setAttribute is Set Attribute.
func (s *session) setAttribute(id string, attribute *kmipkit.Item) bool {
	return s.send("Set Attribute", &kmipkit.SetAttributeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		NewAttribute:     attribute,
	}, &kmipkit.SetAttributeResponse{})
}

// modifyAttribute is Modify Attribute; current is nil when the attribute
// has one value.
func (s *session) modifyAttribute(id string, current, newValue *kmipkit.Item) bool {
	return s.send("Modify Attribute", &kmipkit.ModifyAttributeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		CurrentAttribute: current,
		NewAttribute:     newValue,
	}, &kmipkit.ModifyAttributeResponse{})
}

// deleteAttribute is Delete Attribute, by one of the two ways of naming it.
func (s *session) deleteAttribute(id string, current, reference *kmipkit.Item) bool {
	return s.send("Delete Attribute", &kmipkit.DeleteAttributeRequest{
		UniqueIdentifier:   kmipkit.TextID(id),
		CurrentAttribute:   current,
		AttributeReference: reference,
	}, &kmipkit.DeleteAttributeResponse{})
}

func addSingleValued(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	comment := kmipkit.Text(kmipkit.TagComment, "added by kmipkit")
	if !s.addAttribute(id, comment) {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagComment)
	if !ok {
		return false
	}
	return s.ensure(itemEqual(found, comment), "Get Attributes returned %s", maybeLine(found))
}

// withTwoNames is Create with a Name and Add Attribute of a second one, read
// back: the key and both names.
func (s *session) withTwoNames() (id string, first, second *kmipkit.Item, ok bool) {
	name := s.newName()
	id, ok = s.createAESNamed(256, name, nil)
	if !ok {
		return "", nil, nil, false
	}
	first, second = makeName(name), makeName(s.newName())
	if !s.addAttribute(id, second) {
		return "", nil, nil, false
	}
	names, ok := s.attributes(id, kmipkit.TagName)
	if !ok {
		return "", nil, nil, false
	}
	for _, each := range []*kmipkit.Item{first, second} {
		if !s.ensure(itemsContain(names, each), "%s is not among %s", itemLine(each), itemsLine(names)) {
			return "", nil, nil, false
		}
	}
	return id, first, second, true
}

func addMultiValued(s *session) bool {
	_, _, _, ok := s.withTwoNames()
	return ok
}

func setAttributeTwice(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok || !s.setAttribute(id, kmipkit.Text(kmipkit.TagDescription, "first")) {
		return false
	}
	second := kmipkit.Text(kmipkit.TagDescription, "second")
	if !s.setAttribute(id, second) {
		return false
	}
	found, ok := s.attributes(id, kmipkit.TagDescription)
	if !ok {
		return false
	}
	return s.ensure(onlyItem(found, second), "Get Attributes returned %s", itemsLine(found))
}

func modifySingleValued(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok || !s.addAttribute(id, kmipkit.Text(kmipkit.TagComment, "before")) {
		return false
	}
	after := kmipkit.Text(kmipkit.TagComment, "after")
	if !s.modifyAttribute(id, nil, after) {
		return false
	}
	found, ok := s.attributes(id, kmipkit.TagComment)
	if !ok {
		return false
	}
	return s.ensure(onlyItem(found, after), "Get Attributes returned %s", itemsLine(found))
}

func modifyMultiValued(s *session) bool {
	id, first, second, ok := s.withTwoNames()
	if !ok {
		return false
	}
	third := makeName(s.newName())
	if !s.modifyAttribute(id, first, third) {
		return false
	}
	found, ok := s.attributes(id, kmipkit.TagName)
	if !ok {
		return false
	}
	return s.ensure(len(found) == 2 && itemsContain(found, second) && itemsContain(found, third),
		"Get Attributes returned %s, expected %s and %s", itemsLine(found), itemLine(second), itemLine(third))
}

func deleteByReference(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	comment := kmipkit.Text(kmipkit.TagComment, "to delete")
	if !ok || !s.addAttribute(id, comment) {
		return false
	}
	added, ok := s.attribute(id, kmipkit.TagComment)
	if !ok || !s.ensure(itemEqual(added, comment), "after Add Attribute, Get Attributes returned %s",
		maybeLine(added)) {
		return false
	}
	if !s.deleteAttribute(id, nil, makeReference(kmipkit.TagComment)) {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagComment)
	if !ok {
		return false
	}
	return s.ensure(found == nil, "the Comment is still there: %s", maybeLine(found))
}

func deleteByCurrent(s *session) bool {
	id, first, second, ok := s.withTwoNames()
	if !ok || !s.deleteAttribute(id, second, nil) {
		return false
	}
	found, ok := s.attributes(id, kmipkit.TagName)
	if !ok {
		return false
	}
	return s.ensure(onlyItem(found, first), "Get Attributes returned %s", itemsLine(found))
}

func adjustInterval(s *session) bool {
	id, ok := s.createAESNamed(256, "", kmipkit.Interval(kmipkit.TagProtectionPeriod, 100))
	if !ok {
		return false
	}
	if !s.send("Adjust Attribute", &kmipkit.AdjustAttributeRequest{
		UniqueIdentifier:   kmipkit.TextID(id),
		AttributeReference: makeReference(kmipkit.TagProtectionPeriod),
		AdjustmentType:     kmipkit.AdjustmentTypeIncrement,
		AdjustmentValue:    kmipkit.Interval(kmipkit.TagAdjustmentValue, 5),
	}, &kmipkit.AdjustAttributeResponse{}) {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagProtectionPeriod)
	if !ok {
		return false
	}
	expected := kmipkit.Interval(kmipkit.TagProtectionPeriod, 105)
	return s.ensure(itemEqual(found, expected), "Get Attributes returned %s", maybeLine(found))
}

func attributeOperations(s *session) {
	// [operations/get-attributes/named-attributes]
	// The server gives the six attributes that were asked for, with the values of the Create, and
	// no other.
	// KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="State"/>
	//     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
	//     <AttributeReference type="Enumeration" value="CryptographicLength"/>
	//     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
	//     <AttributeReference type="Enumeration" value="Name"/>
	//     <AttributeReference type="Enumeration" value="ObjectType"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get Attributes", "named attributes",
		"Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, "+
			"Cryptographic Usage Mask, Name, Object Type)",
		getNamedAttributes)
	// [operations/get-attributes/all]
	// Asked for no attribute in particular, the server gives them all: the State at least. The
	// second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
	// that the rest can be read.
	// It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
	// Text String as Short Unique Identifier.
	// KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
	// 2.0, 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1, for all attributes, as the library reads them:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get Attributes", "all attributes, as the library reads them",
		"Create; Get Attributes with no Attribute Reference", getAllAttributes(asTheLibraryReads))
	// [operations/get-attributes/all]
	// Asked for no attribute in particular, the server gives them all: the State at least. The
	// second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
	// that the rest can be read.
	// It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
	// Text String as Short Unique Identifier.
	// KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
	// 2.0, 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1, for all attributes, as the library reads them:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get Attributes",
		"all attributes, accepting a Text String as Short Unique Identifier",
		"Create; Get Attributes with no Attribute Reference", getAllAttributes(tolerant))

	// [operations/get-attribute-list/a-symmetric-key]
	// The server says which attributes the key has: those it always has are in the list.
	// KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributeList"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get Attribute List", "a symmetric key", "Create; Get Attribute List",
		getAttributeList)

	// [operations/add-attribute/a-single-valued-attribute-not-yet]
	// A Comment that the key did not have is there afterwards.
	// KMIP: Add Attribute (6.1.2); Comment (4.9).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="AddAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Comment type="TextString" value="added by kmipkit"/>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Add Attribute", "a single-valued attribute not yet set",
		"Create; Add Attribute (Comment); Get Attributes (Comment)", addSingleValued)
	// [operations/add-attribute/another-instance-of-a-multi-valued]
	// A second Name is there afterwards, beside the first.
	// KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="AddAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Add Attribute", "another instance of a multi-valued attribute",
		"Create with a Name; Add Attribute (a second Name); Get Attributes (Name)", addMultiValued)

	// [operations/set-attribute/replace-the-value-of-an-attribute]
	// The second value takes the place of the first: the key has one Description.
	// KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0
	// and 2.1, 4.22 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SetAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Description type="TextString" value="first"/>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Set Attribute", "replace the value of an attribute",
		"Create; Set Attribute (Description) twice; Get Attributes (Description)", setAttributeTwice)

	// [operations/modify-attribute/a-single-valued-attribute]
	// The new Comment takes the place of the one there was.
	// KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ModifyAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Comment type="TextString" value="after"/>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Modify Attribute", "a single-valued attribute",
		"Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get "+
			"Attributes",
		modifySingleValued)
	// [operations/modify-attribute/one-instance-of-a-multi-valued]
	// Of two Names, the one given as Current Attribute changes, and the other stays.
	// KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
	// 2.1, 4.36 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ModifyAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CurrentAttribute>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </CurrentAttribute>
	//     <NewAttribute>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_1"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Modify Attribute", "one instance of a multi-valued attribute",
		"Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute "+
			"(Current Attribute: the first Name, New Attribute: a third Name); Get Attributes",
		modifyMultiValued)

	// [operations/delete-attribute/by-attribute-reference]
	// The Comment, named by its tag, is no longer there.
	// KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeleteAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="Comment"/>
	//   </RequestPayload>
	s.check(areaOperation, "Delete Attribute", "by Attribute Reference",
		"Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute "+
			"Reference: Comment); Get Attributes",
		deleteByReference)
	// [operations/delete-attribute/by-current-attribute]
	// Of two Names, the one given with its value is no longer there, and the other stays.
	// KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1,
	// 4.36 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeleteAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CurrentAttribute>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </CurrentAttribute>
	//   </RequestPayload>
	s.check(areaOperation, "Delete Attribute", "by Current Attribute",
		"Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute "+
			"(Current Attribute: the second Name); Get Attributes",
		deleteByCurrent)

	// [operations/adjust-attribute/increment-an-interval]
	// A Protection Period of 100 seconds that is incremented by 5 is of 105.
	// KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="AdjustAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
	//     <AdjustmentType type="Enumeration" value="Increment"/>
	//     <AdjustmentValue type="Interval" value="5"/>
	//   </RequestPayload>
	s.check(areaOperation, "Adjust Attribute", "increment an Interval",
		"Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); "+
			"Get Attributes",
		adjustInterval)
}

// ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG --------

func encryptGCM(s *session) bool {
	material := kitBytes(6, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	plaintext := []byte("a message for one reader")
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", &kmipkit.EncryptRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		// Random IV is how a client asks the server for the IV (KMIP 2.1,
		// section 4.16): without it a server may refuse.
		CryptographicParameters: gcmRandomIV(),
		Data:                    kmipkit.DataBytes(plaintext),
	}, encrypted) {
		return false
	}
	if encrypted.Data == nil {
		return s.failWrong("no Data")
	}
	if encrypted.IVCounterNonce == nil {
		return s.failWrong("no IV/Counter/Nonce in the response")
	}
	if encrypted.AuthenticatedEncryptionTag == nil {
		return s.failWrong("no Authenticated Encryption Tag in the response")
	}
	if !s.isSealed(encrypted.IVCounterNonce, encrypted.AuthenticatedEncryptionTag) {
		return false
	}
	opened, ok := localOpen(localAESGCM(material), material, encrypted.IVCounterNonce, []byte{},
		encrypted.Data, encrypted.AuthenticatedEncryptionTag)
	return s.ensure(ok && bytesEqual(opened, plaintext), "OpenSSL cannot decrypt what the server encrypted")
}

func decryptGCM(s *session) bool {
	material := kitBytes(7, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	plaintext := []byte("a message for one reader")
	iv := kitBytes(8, 12)
	ciphertext, tag, ok := localSeal(localAESGCM(material), material, iv, []byte{}, plaintext)
	if !s.localOK(ok) {
		return false
	}
	decrypted := &kmipkit.DecryptResponse{}
	if !s.send("Decrypt", &kmipkit.DecryptRequest{
		UniqueIdentifier:           kmipkit.TextID(id),
		CryptographicParameters:    gcm(),
		Data:                       kmipkit.DataBytes(ciphertext),
		IVCounterNonce:             iv,
		AuthenticatedEncryptionTag: tag,
	}, decrypted) {
		return false
	}
	return s.ensure(decrypted.Data != nil && bytesEqual(decrypted.Data, plaintext), "Decrypt returned other data")
}

// pssSHA256 is the parameters of RSASSA-PSS with SHA-256.
func pssSHA256() *kmipkit.Item {
	return kitPadded(kmipkit.CryptographicAlgorithmRSA, kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256)
}

func signPSS(s *session) bool {
	privateID, publicID, ok := s.keyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0,
		kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)
	if !ok {
		return false
	}
	data := []byte("signed by the server")
	signed := &kmipkit.SignResponse{}
	if !s.send("Sign", &kmipkit.SignRequest{
		UniqueIdentifier:        kmipkit.TextID(privateID),
		CryptographicParameters: pssSHA256(),
		Data:                    kmipkit.DataBytes(data),
	}, signed) {
		return false
	}
	if signed.SignatureData == nil {
		return s.failWrong("no Signature Data")
	}
	spki, ok := s.publicKeyInfo(publicID)
	if !ok {
		return false
	}
	key := s.localPublicKeyFromDER(spki)
	if !s.localOK(key != nil) {
		return false
	}
	valid, ok := localVerify(key, kmipkit.HashingAlgorithmSHA256, rsaPSS, data, signed.SignatureData)
	if !s.localOK(ok) {
		return false
	}
	return s.ensure(valid, "OpenSSL does not accept the server's signature")
}

// expectInvalid settles a verification that must not say Valid: the server
// may answer Invalid or refuse. answered is whether the request succeeded,
// and indicator the Validity Indicator of its response (0: none).
func (s *session) expectInvalid(what string, answered bool, indicator kmipkit.ValidityIndicator) bool {
	if answered {
		return s.ensure(indicator == kmipkit.ValidityIndicatorInvalid, "%s gives %s, expected Invalid", what,
			maybeEnum(kmipkit.TagValidityIndicator, uint32(indicator)))
	}
	if !s.wasRefused() {
		return false
	}
	s.note("%s: refused with %s instead of answering Invalid", what, s.refusalReason())
	s.forgive()
	return true
}

func signatureVerifyPSS(s *session) bool {
	key := localRSA()
	spki, ok := localPublicKeyToDER(key)
	if !s.localOK(ok) {
		return false
	}
	object := makeKey(kmipkit.TagPublicKey,
		makeKeyBlock(kmipkit.KeyFormatTypeX509, spki, kmipkit.CryptographicAlgorithmRSA, 2048))
	publicID, ok := s.register(object,
		kitKeyAttributes(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.CryptographicUsageMaskVerify))
	if !ok || !s.activate(publicID) {
		return false
	}
	data := []byte("signed by the client")
	signature, ok := localSign(key, kmipkit.HashingAlgorithmSHA256, rsaPSS, data)
	if !s.localOK(ok) {
		return false
	}
	request := &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(publicID),
		CryptographicParameters: pssSHA256(),
		Data:                    kmipkit.DataBytes(data),
		SignatureData:           signature,
	}
	verified := &kmipkit.SignatureVerifyResponse{}
	if !s.send("Signature Verify", request, verified) {
		return false
	}
	if !s.ensure(verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, "a valid signature gives %s",
		maybeEnum(kmipkit.TagValidityIndicator, uint32(verified.ValidityIndicator))) {
		return false
	}
	request.CryptographicParameters = pssSHA256()
	request.Data = kmipkit.DataBytes([]byte("signed by someone else"))
	altered := &kmipkit.SignatureVerifyResponse{}
	answered := s.send("Signature Verify of altered data", request, altered)
	return s.expectInvalid("Signature Verify of altered data", answered, altered.ValidityIndicator)
}

// hmacSHA256 is the parameters that name HMAC-SHA256 and nothing else.
func hmacSHA256() *kmipkit.Item {
	return kitPadded(kmipkit.CryptographicAlgorithmHMACSHA256, 0, 0)
}

func macHMAC(s *session) bool {
	material := kitBytes(9, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmHMACSHA256, material, macUsage)
	if !ok {
		return false
	}
	data := []byte("authenticated by the server")
	mac := &kmipkit.MACResponse{}
	if !s.send("MAC", &kmipkit.MACRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		CryptographicParameters: hmacSHA256(),
		Data:                    kmipkit.DataBytes(data),
	}, mac) {
		return false
	}
	// Absent on one side and present on the other is different too.
	expected, ok := localHMAC(kmipkit.HashingAlgorithmSHA256, material, data)
	if !ok {
		expected = nil
	}
	return s.ensure(bytesEqual(mac.MACData, expected), "MAC Data is %s, OpenSSL computes %s",
		kitHex(mac.MACData), kitHex(expected))
}

func macVerifyHMAC(s *session) bool {
	material := kitBytes(10, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmHMACSHA256, material, macUsage)
	if !ok {
		return false
	}
	data := []byte("authenticated by the client")
	mac, ok := localHMAC(kmipkit.HashingAlgorithmSHA256, material, data)
	if !s.localOK(ok) {
		return false
	}
	request := &kmipkit.MACVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		CryptographicParameters: hmacSHA256(),
		Data:                    kmipkit.DataBytes(data),
		MACData:                 mac,
	}
	verified := &kmipkit.MACVerifyResponse{}
	if !s.send("MAC Verify", request, verified) {
		return false
	}
	if !s.ensure(verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, "a valid MAC gives %s",
		maybeEnum(kmipkit.TagValidityIndicator, uint32(verified.ValidityIndicator))) {
		return false
	}
	request.CryptographicParameters = hmacSHA256()
	request.Data = kmipkit.DataBytes([]byte("something else"))
	altered := &kmipkit.MACVerifyResponse{}
	answered := s.send("MAC Verify of altered data", request, altered)
	return s.expectInvalid("MAC Verify of altered data", answered, altered.ValidityIndicator)
}

func hashSHA256(s *session) bool {
	data := []byte("abc")
	hashed := &kmipkit.HashResponse{}
	if !s.send("Hash", &kmipkit.HashRequest{
		CryptographicParameters: makeParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256}),
		Data:                    kmipkit.DataBytes(data),
	}, hashed) {
		return false
	}
	expected, ok := localHashed(kmipkit.HashingAlgorithmSHA256, data)
	if !s.localOK(ok) {
		return false
	}
	return s.ensure(hashed.Data != nil && bytesEqual(hashed.Data, expected), "the digest is not SHA-256 of the data")
}

func rngRetrieveTwice(s *session) bool {
	request := &kmipkit.RNGRetrieveRequest{DataLength: 32}
	first, second := &kmipkit.RNGRetrieveResponse{}, &kmipkit.RNGRetrieveResponse{}
	if !s.send("RNG Retrieve", request, first) || !s.send("RNG Retrieve", request, second) {
		return false
	}
	if !s.ensure(len(first.Data) == 32 && len(second.Data) == 32, "the server returned %d and %d bytes",
		len(first.Data), len(second.Data)) {
		return false
	}
	return s.ensure(!bytesEqual(first.Data, second.Data), "two requests returned the same bytes")
}

func rngSeed32(s *session) bool {
	seeded := &kmipkit.RNGSeedResponse{}
	if !s.send("RNG Seed", &kmipkit.RNGSeedRequest{Data: kitBytes(11, 32)}, seeded) {
		return false
	}
	s.note("Data Length in the response: %d", seeded.DataLength)
	return s.ensure(seeded.DataLength >= 0 && seeded.DataLength <= 32, "the server says it used %d of 32 bytes",
		seeded.DataLength)
}

func cryptography(s *session) {
	// [operations/encrypt/aes-256-gcm-iv-from-the-server]
	// The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
	// OpenSSL opens the result with the key that was registered.
	// It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
	// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
	// and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1, for Encrypt:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <RandomIV type="Boolean" value="true"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(24 bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "Encrypt", "AES-256-GCM, IV from the server",
		"Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
		encryptGCM)
	s.also(areaBaseObject, "Data")
	s.also(areaBaseObject, "Authenticated Encryption Tag")
	// [operations/decrypt/aes-256-gcm-encrypted-here]
	// What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
	// the tag it is given.
	// KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0
	// and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(24 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
	//     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
	//   </RequestPayload>
	s.check(areaOperation, "Decrypt", "AES-256-GCM, encrypted here",
		"Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)", decryptGCM)

	// [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
	// OpenSSL verifies the signature with the public key of the pair that the server made.
	// It makes 2 checks: Sign | Signature Data.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
	// 2.0 and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1, for Sign:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PSS"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <SaltLength type="Integer" value="32"/>
	//       <MaskGenerator type="Enumeration" value="MGF1"/>
	//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(20 bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
		"Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; "+
			"verify here with OpenSSL",
		signPSS)
	s.also(areaBaseObject, "Signature Data")
	// [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
	// A signature made by OpenSSL is Valid for its data, and is not for other data.
	// KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SignatureVerify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PSS"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <SaltLength type="Integer" value="32"/>
	//       <MaskGenerator type="Enumeration" value="MGF1"/>
	//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(20 bytes)"/>
	//     <SignatureData type="ByteString" value="(bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
		"Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature "+
			"Verify (valid, then altered data)",
		signatureVerifyPSS)

	// [operations/mac/hmac-sha256]
	// The MAC is the one that OpenSSL computes with the same key.
	// It makes 2 checks: MAC | MAC Data.
	// KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
	// It sends, in KMIP 2.1, for MAC:
	//   <Operation type="Enumeration" value="MAC"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(27 bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "MAC", "HMAC-SHA256",
		"Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL", macHMAC)
	s.also(areaBaseObject, "MAC Data")
	// [operations/mac-verify/hmac-sha256-computed-here]
	// A MAC computed by OpenSSL is Valid for its data, and is not for other data.
	// KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="MACVerify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(27 bytes)"/>
	//     <MACData type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "MAC Verify", "HMAC-SHA256, computed here",
		"Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)", macVerifyHMAC)

	// [operations/hash/sha-256]
	// The hash is the one that OpenSSL computes.
	// KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Hash"/>
	//   <RequestPayload>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="616263"/>
	//   </RequestPayload>
	s.check(areaOperation, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", hashSHA256)

	// [operations/rng-retrieve/32-bytes]
	// The server gives 32 random bytes, and others the second time.
	// It makes 2 checks: RNG Retrieve | Data Length.
	// KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
	// It sends, in KMIP 2.1, for RNG Retrieve:
	//   <Operation type="Enumeration" value="RNGRetrieve"/>
	//   <RequestPayload>
	//     <DataLength type="Integer" value="32"/>
	//   </RequestPayload>
	s.check(areaOperation, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice",
		rngRetrieveTwice)
	s.also(areaBaseObject, "Data Length")
	// [operations/rng-seed/32-bytes]
	// The server takes a seed, and says how many of its 32 bytes it used.
	// KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="RNGSeed"/>
	//   <RequestPayload>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", rngSeed32)
}

// ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair -------------------------

func createKeyPairRSA(s *session) bool {
	privateID, publicID, ok := s.createKeyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0,
		kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)
	if !ok {
		return false
	}
	privateObject, ok := s.get(privateID)
	if !ok {
		return false
	}
	if !s.ensure(kitObjectType(privateObject) == kmipkit.ObjectTypePrivateKey, "the private key is a %s",
		describe(privateObject)) {
		return false
	}
	publicObject, ok := s.get(publicID)
	if !ok {
		return false
	}
	if !s.ensure(kitObjectType(publicObject) == kmipkit.ObjectTypePublicKey, "the public key is a %s",
		describe(publicObject)) {
		return false
	}
	return s.expectLink(privateID, kmipkit.LinkTypePublicKeyLink, publicID) &&
		s.expectLink(publicID, kmipkit.LinkTypePrivateKeyLink, privateID)
}

func deriveKeyPBKDF2(s *session) bool {
	password := []byte("correct horse battery staple")
	base, ok := s.registerPassword(password)
	if !ok {
		return false
	}
	salt := kitBytes(12, 16)
	parameters := kmipkit.Structure(kmipkit.TagDerivationParameters,
		makeParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256}),
		kmipkit.Bytes(kmipkit.TagSalt, salt),
		kmipkit.Integer(kmipkit.TagIterationCount, 1000))

	derived := &kmipkit.DeriveKeyResponse{}
	if !s.send("Derive Key", &kmipkit.DeriveKeyRequest{
		ObjectType:           kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers:    []kmipkit.ID{kmipkit.TextID(base)},
		DerivationMethod:     kmipkit.DerivationMethodPBKDF2,
		DerivationParameters: parameters,
		Attributes:           aes256Attributes(),
	}, derived) {
		return false
	}
	s.track(derived.UniqueIdentifier.Text)
	key, ok := s.getBytes(derived.UniqueIdentifier.Text)
	if !ok {
		return false
	}
	expected, ok := localPBKDF2(kmipkit.HashingAlgorithmSHA256, password, salt, 1000, 32)
	same := ok && bytesEqual(key, expected)
	return s.ensure(same, "the derived key is not PBKDF2-HMAC-SHA256 of the password")
}

func reKeyActive(s *session) bool {
	old, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	// Before Re-key: after it a server may have deactivated the old key, and
	// not let Get read it.
	oldKey, ok := s.getBytes(old)
	if !ok {
		return false
	}
	newID, ok := s.reKey(old, nil, nil)
	if !ok {
		return false
	}
	newKey, ok := s.getBytes(newID)
	if !ok {
		return false
	}
	state, ok := s.state(old)
	if !ok {
		return false
	}
	s.note("State of the old key: %s", enumName(kmipkit.TagState, uint32(state)))
	if !s.ensure(len(newKey) == 32 && !bytesEqual(newKey, oldKey), "the new key is not a different 256-bit key") {
		return false
	}
	return s.expectLink(newID, kmipkit.LinkTypeReplacedObjectLink, old) &&
		s.expectLink(old, kmipkit.LinkTypeReplacementObjectLink, newID)
}

func reKeyWithOffset(s *session) bool {
	old, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	newID, ok := s.reKey(old, ptr[uint32](3600), nil)
	if !ok {
		return false
	}
	state, ok := s.state(newID)
	if !ok {
		return false
	}
	stateName := enumName(kmipkit.TagState, uint32(state))
	s.note("State of the new key: %s", stateName)
	// Activation Date = Initial Date + Offset, so the key is not active yet
	// (2.1 §6.1.40).
	if !s.ensure(state == kmipkit.StatePreActive,
		"the new key is %s; with an Offset in the future it must be Pre-Active", stateName) {
		return false
	}
	dates, ok := s.attributes(newID, kmipkit.TagInitialDate, kmipkit.TagActivationDate)
	if !ok {
		return false
	}
	seconds := func(tag kmipkit.Tag) (int64, string) {
		when, ok := itemsGet(dates, tag).AsDateTime()
		if !ok {
			return 0, "None"
		}
		return when.Unix(), fmt.Sprintf("Some(%d)", when.Unix())
	}
	initial, initialText := seconds(kmipkit.TagInitialDate)
	activation, activationText := seconds(kmipkit.TagActivationDate)
	apart := activation - initial - 3600
	// A few seconds: the server may read its clock twice.
	return s.ensure(initialText != "None" && activationText != "None" && apart >= -5 && apart <= 5,
		"Initial Date %s and Activation Date %s are not 3600 seconds apart", initialText, activationText)
}

func reKeyKeyPairRSA(s *session) bool {
	privateID, publicID, ok := s.keyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0,
		kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)
	if !ok {
		return false
	}
	answer := &kmipkit.ReKeyKeyPairResponse{}
	if !s.send("Re-key Key Pair", &kmipkit.ReKeyKeyPairRequest{
		PrivateKeyUniqueIdentifier: kmipkit.TextID(privateID),
	}, answer) {
		return false
	}
	newPrivate := answer.PrivateKeyUniqueIdentifier.Text
	newPublic := answer.PublicKeyUniqueIdentifier.Text
	s.track(newPublic)
	s.track(newPrivate)
	if !s.ensure(newPrivate != privateID, "Re-key Key Pair returned the same private key") ||
		!s.ensure(newPublic != publicID, "Re-key Key Pair returned the same public key") {
		return false
	}
	return s.expectLink(newPrivate, kmipkit.LinkTypePublicKeyLink, newPublic) &&
		s.expectLink(newPrivate, kmipkit.LinkTypeReplacedObjectLink, privateID) &&
		s.expectLink(privateID, kmipkit.LinkTypeReplacementObjectLink, newPrivate)
}

func keyDerivationAndRotation(s *session) {
	// [operations/create-key-pair/rsa-2048]
	// Get gives a private and a public key, and each has a Link to the other.
	// KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-private"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-public"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.check(areaOperation, "Create Key Pair", "RSA-2048",
		"Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)", createKeyPairRSA)

	// [operations/derive-key/pbkdf2-with-hmac-sha256]
	// The key derived from a password is the one that OpenSSL derives with the same salt and
	// iterations.
	// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
	// 7.12 in 2.1, 7.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeriveKey"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <DerivationMethod type="Enumeration" value="PBKDF2"/>
	//     <DerivationParameters>
	//       <CryptographicParameters>
	//         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       </CryptographicParameters>
	//       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
	//       <IterationCount type="Integer" value="1000"/>
	//     </DerivationParameters>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Derive Key", "PBKDF2 with HMAC-SHA256",
		"Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, "+
			"salt, 1000 iterations, AES-256); Get; compare with OpenSSL",
		deriveKeyPBKDF2)

	// [operations/re-key/an-active-aes-key]
	// The new key is another object with other bytes, and is linked to the old one, which stays.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Re-key", "an Active AES key",
		"Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
		reKeyActive)
	// [operations/re-key/with-an-offset]
	// With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
	// its Initial Date.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial
	// Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Offset type="Interval" value="3600"/>
	//   </RequestPayload>
	s.check(areaOperation, "Re-key", "with an Offset",
		"Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, "+
			"Activation Date)", reKeyWithOffset)

	// [operations/re-key-key-pair/an-active-rsa-2048-pair]
	// Both keys of the new pair are other objects, linked to the old ones.
	// KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
	// 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKeyKeyPair"/>
	//   <RequestPayload>
	//     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Re-key Key Pair", "an Active RSA-2048 pair",
		"Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old "+
			"private keys",
		reKeyKeyPairRSA)
}

// registerPassword is Register and Activate: a password as Secret Data,
// usable to derive keys.
func (s *session) registerPassword(password []byte) (string, bool) {
	// A Raw key block with its length and no algorithm.
	bits := int32(len(password) * 8)
	secret := kmipkit.Structure(kmipkit.TagSecretData,
		kmipkit.Enumeration(kmipkit.TagSecretDataType, kmipkit.SecretDataTypePassword),
		makeKeyBlock(kmipkit.KeyFormatTypeRaw, password, 0, bits))
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey))
	id, ok := s.register(secret, attributes)
	return id, ok && s.activate(id)
}

// expectLink fails unless the object from has a Link of linkType to the
// object to.
func (s *session) expectLink(from string, linkType kmipkit.LinkType, to string) bool {
	links, ok := s.attributes(from, s.linkTag(linkType))
	if !ok {
		return false
	}
	wanted := s.makeLinkAttribute(linkType, to)
	return s.ensure(itemsContain(links, wanted), "%s has no %s to %s; its links: %s", from,
		enumName(kmipkit.TagLinkType, uint32(linkType)), to, itemsLine(links))
}

// ---- Certify, Re-certify, Validate --------------------------------------------------

// addSubjectAttributes adds the attributes of a certificate subject, as
// KMIP 2.x defines them: one attribute each.
func addSubjectAttributes(attributes *kmipkit.Attributes, commonName string) {
	attributes.AddText(kmipkit.TagCertificateSubjectCN, commonName)
	attributes.AddText(kmipkit.TagCertificateSubjectO, "KMIPKit interoperability")
	attributes.AddText(kmipkit.TagCertificateSubjectC, "ES")
}

// cosmianSubject is the same subject inside the structure Cosmian KMS reads,
// Certificate Attributes.
func cosmianSubject(commonName string) *kmipkit.Item {
	return cosmian.CertificateAttributes{
		SubjectCN: commonName,
		SubjectO:  "KMIPKit interoperability",
		SubjectC:  "ES",
	}.Item()
}

// certifyingPair is an RSA-2048 pair that can sign certificates, both keys
// Active.
func (s *session) certifyingPair() (string, string, bool) {
	return s.keyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0,
		kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskCertificateSign,
		kmipkit.CryptographicUsageMaskVerify)
}

// certifyNeeds is what a refusal of Certify or Re-certify often means: the
// server signs with a certificate authority of its own, and has none, or the
// user may not use it.
const certifyNeeds = "Certify and Re-certify sign with a certificate authority of the " +
	"server: a refusal can mean it has none, or this user may not use it"

// certifying adds certifyNeeds as a note if the server refused Certify or
// Re-certify as not allowed or not supported.
func (s *session) certifying() {
	reason := s.refusalReason()
	if reason == "Permission Denied" || strings.HasSuffix(reason, "Not Supported") {
		s.note("%s", certifyNeeds)
	}
}

// certify is Certify of the public key publicID ("": the request says
// which) with these attributes: the certificate.
func (s *session) certify(step, publicID string, requestType kmipkit.CertificateRequestType,
	certificateRequest []byte, attributes *kmipkit.Attributes) (string, bool) {
	certified := &kmipkit.CertifyResponse{}
	request := &kmipkit.CertifyRequest{
		UniqueIdentifier:        idOrNone(publicID),
		CertificateRequestType:  requestType,
		CertificateRequestValue: certificateRequest,
		Attributes:              attributes,
	}
	if !s.send(step, request, certified) {
		s.certifying()
		return "", false
	}
	s.track(certified.UniqueIdentifier.Text)
	return certified.UniqueIdentifier.Text, true
}

// selfSigned certifies a new RSA public key, self-signed. The subject is given
// as the attributes KMIP defines, or, the flexible way against Cosmian KMS, in
// the structure it reads.
func (s *session) selfSigned(commonName string) (certificate, privateID, publicID string, ok bool) {
	ofVendor := s.way == wayFlexible && vendorIs("cosmian")
	if ofVendor {
		s.note("the subject is in the structure of the vendor")
	}
	return s.selfSignedWith(commonName, ofVendor)
}

// selfSignedWith is selfSigned with the subject in the structure of Cosmian
// KMS, or as attributes.
func (s *session) selfSignedWith(commonName string, ofCosmian bool) (certificate, privateID, publicID string,
	ok bool) {
	privateID, publicID, ok = s.certifyingPair()
	if !ok {
		return "", privateID, publicID, false
	}
	attributes := kmipkit.NewAttributes().
		AddEnumeration(kmipkit.TagCertificateType, uint32(kmipkit.CertificateTypeX509))
	if ofCosmian {
		attributes.Add(cosmianSubject(commonName))
	} else {
		addSubjectAttributes(attributes, commonName)
	}
	certificate, ok = s.certify("Certify", publicID, 0, nil, attributes)
	return certificate, privateID, publicID, ok
}

// issued is a certificate the server issued, for a check that needs one and
// does not care how it was asked for: selfSigned, and if the server refuses
// to certify a public key from attributes, a PKCS#10 request made here,
// which the server signs with an authority of its own.
func (s *session) issued(commonName string) (string, bool) {
	certificate, _, _, ok := s.selfSigned(commonName)
	if ok {
		return certificate, true
	}
	if !s.wasRefused() {
		return "", false
	}
	s.forgive()
	certificate, ok = s.certifyARequest(commonName)
	if !ok {
		return "", false
	}
	s.note("the server did not certify a public key from attributes: the certificate " +
		"is of a PKCS#10 request, signed by an authority of the server")
	return certificate, true
}

// certifyARequest is Certify of a PKCS#10 request made here, with nothing
// else: the server chooses who signs. The certificate.
func (s *session) certifyARequest(commonName string) (string, bool) {
	request, ok := localCertificateRequest(localRSA(), commonName)
	if !s.localOK(ok) {
		return "", false
	}
	return s.certify("Certify a certificate request", "", kmipkit.CertificateRequestTypePKCS10, request, nil)
}

// getCertificate is Get of a certificate.
func (s *session) getCertificate(id string) (x509, bool) {
	object, ok := s.get(id)
	if !ok || !s.ensure(object.Tag == kmipkit.TagCertificate, "Get returned a %s", describe(object)) {
		return nil, false
	}
	parsed := s.localX509FromDER(childBytes(object, kmipkit.TagCertificateValue))
	return parsed, s.localOK(parsed != nil)
}

// expectCertificate is Get of a certificate, which must have the subject the
// checks ask for with this common name, and this public key (or that of this
// private key).
func (s *session) expectCertificate(id, commonName string, key pkey) (x509, bool) {
	certificate, ok := s.getCertificate(id)
	if !ok {
		return nil, false
	}
	subject := localSubject(certificate)
	s.note("subject: %s", subject)
	for _, each := range [][2]string{{"CN", commonName}, {"O", "KMIPKit interoperability"}, {"C", "ES"}} {
		if !s.ensure(localSubjectHas(certificate, each[0], each[1]), "the %s of the subject %s is not %s",
			each[0], subject, each[1]) {
			return nil, false
		}
	}
	return certificate, s.ensure(localSamePublicKey(certificate, key), "the certificate has another public key")
}

// expectCertificateOf is the same, with the key of a public key of the server.
func (s *session) expectCertificateOf(id, commonName, publicID string) bool {
	block, ok := s.getBlock(publicID, 0)
	if !ok {
		return false
	}
	key := s.publicOf(block)
	if key == nil {
		return false
	}
	_, ok = s.expectCertificate(id, commonName, key)
	return ok
}

func certifyKMIPSubject(s *session) bool {
	_, publicID, ok := s.certifyingPair()
	if !ok {
		return false
	}
	commonName := s.newName()
	attributes := kmipkit.NewAttributes().
		AddEnumeration(kmipkit.TagCertificateType, uint32(kmipkit.CertificateTypeX509))
	addSubjectAttributes(attributes, commonName)
	certificate, ok := s.certify("Certify", publicID, 0, nil, attributes)
	if !ok {
		return false
	}
	return s.expectCertificateOf(certificate, commonName, publicID) &&
		s.expectLink(certificate, kmipkit.LinkTypePublicKeyLink, publicID) &&
		s.expectLink(publicID, kmipkit.LinkTypeCertificateLink, certificate)
}

func certifyCosmianSubject(s *session) bool {
	commonName := s.newName()
	certificate, _, publicID, ok := s.selfSignedWith(commonName, true)
	if !ok {
		return false
	}
	return s.expectCertificateOf(certificate, commonName, publicID) &&
		s.expectLink(certificate, kmipkit.LinkTypePublicKeyLink, publicID) &&
		s.expectLink(publicID, kmipkit.LinkTypeCertificateLink, certificate)
}

// certifiedByVendor is the certificate, in DER, that Certify of a new public
// key makes with one of Cosmian's vendor attributes.
func (s *session) certifiedByVendor(name kmipkit.VendorAttributeName, value any) ([]byte, bool) {
	_, publicID, ok := s.certifyingPair()
	if !ok {
		return nil, false
	}
	certificate, ok := s.certify("Certify", publicID, 0, nil, kmipkit.NewAttributes().
		AddEnumeration(kmipkit.TagCertificateType, uint32(kmipkit.CertificateTypeX509)).
		Add(cosmianSubject(s.newName())).
		AddVendorAttribute(name, value))
	if !ok {
		return nil, false
	}
	read, ok := s.getCertificate(certificate)
	if !ok {
		return nil, false
	}
	der, ok := localX509ToDER(read)
	return der, s.localOK(ok)
}

func certifyForDays(s *session) bool {
	der, ok := s.certifiedByVendor(cosmian.AttributeRequestedValidityDays, 7)
	if !ok {
		return false
	}
	certificate, err := gox509.ParseCertificate(der)
	if err != nil {
		return s.failWrong("the certificate cannot be read: %s", err)
	}
	days := int(certificate.NotAfter.Sub(certificate.NotBefore).Hours() / 24)
	return s.ensure(days == 7, "the certificate lasts %d days", days)
}

func certifyWithExtension(s *session) bool {
	der, ok := s.certifiedByVendor(cosmian.AttributeX509Extension,
		[]byte("[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"))
	// Basic Constraints in DER: critical, an authority, with a path length of 0.
	wanted := []byte{0x30, 0x12, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
		0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00}
	return ok && s.ensure(bytes.Contains(der, wanted),
		"the certificate does not have the Basic Constraints asked for")
}

func certifyRequest(s *session) bool {
	issuerName := s.newName()
	issuerCertificate, issuerPrivate, _, ok := s.selfSigned(issuerName)
	if !ok {
		return false
	}
	commonName := s.newName()
	request, ok := localCertificateRequest(localRSA(), commonName)
	if !s.localOK(ok) {
		return false
	}
	attributes := kmipkit.NewAttributes().Add(s.makeLinkAttribute(kmipkit.LinkTypePrivateKeyLink, issuerPrivate))
	certificate, ok := s.certify("Certify a certificate request", "", kmipkit.CertificateRequestTypePKCS10,
		request, attributes)
	if !ok {
		return false
	}
	issued, ok := s.expectCertificate(certificate, commonName, localRSA())
	if !ok {
		return false
	}
	issuer, ok := s.getCertificate(issuerCertificate)
	if !ok {
		return false
	}
	issuerKey := s.localX509PublicKey(issuer)
	if !s.localOK(issuerKey != nil) {
		return false
	}
	// 1: the signature is the issuer's; 0: it is not; less: it could not be
	// checked.
	verified := C.ops_x509_verify(issued, issuerKey)
	if !s.localOK(verified >= 0) {
		return false
	}
	return s.ensure(verified == 1, "the certificate is not signed by the issuer")
}

func certifyRequestAlone(s *session) bool {
	commonName := s.newName()
	certificate, ok := s.certifyARequest(commonName)
	if !ok {
		return false
	}
	issued, ok := s.expectCertificate(certificate, commonName, localRSA())
	if !ok {
		return false
	}
	s.note("issuer: %s", localIssuer(issued))
	return true
}

func reCertifyIssued(s *session) bool {
	commonName := s.newName()
	certificate, ok := s.issued(commonName)
	if !ok {
		return false
	}
	original, ok := s.getCertificate(certificate)
	if !ok {
		return false
	}
	key := s.localX509PublicKey(original)
	if !s.localOK(key != nil) {
		return false
	}
	// Whether the server activates certificates or not does not matter.
	if !s.activate(certificate) {
		s.forgive()
	}
	answer := &kmipkit.ReCertifyResponse{}
	renewed := s.send("Re-certify", &kmipkit.ReCertifyRequest{UniqueIdentifier: kmipkit.TextID(certificate)}, answer)
	// A server that does not keep the request a certificate came from has
	// nothing to renew it with: the request goes again.
	if !renewed && s.wasRefused() {
		refusal := s.failure
		s.forgive()
		request, ok := localCertificateRequest(localRSA(), commonName)
		if !s.localOK(ok) {
			return false
		}
		renewed = s.send("Re-certify with a certificate request", &kmipkit.ReCertifyRequest{
			UniqueIdentifier:        kmipkit.TextID(certificate),
			CertificateRequestType:  kmipkit.CertificateRequestTypePKCS10,
			CertificateRequestValue: request,
		}, answer)
		if renewed {
			s.note("the server renews the certificate with its request sent again")
			key = localRSA()
		} else {
			s.failed, s.failure = true, refusal
		}
	}
	if !renewed {
		s.certifying()
		return false
	}
	renewedID := answer.UniqueIdentifier.Text
	s.track(renewedID)
	if !s.ensure(renewedID != certificate, "Re-certify returned the same Unique Identifier") {
		return false
	}
	renewal, ok := s.expectCertificate(renewedID, commonName, key)
	if !ok {
		return false
	}
	before, okBefore := localX509ToDER(original)
	after, okAfter := localX509ToDER(renewal)
	if !s.localOK(okBefore && okAfter) {
		return false
	}
	return s.ensure(!bytesEqual(before, after), "Re-certify returned the same certificate") &&
		s.expectLink(renewedID, kmipkit.LinkTypeReplacedObjectLink, certificate) &&
		s.expectLink(certificate, kmipkit.LinkTypeReplacementObjectLink, renewedID)
}

// validate is Validate of one certificate: what the server says of it.
func (s *session) validate(step string, request *kmipkit.ValidateRequest) (kmipkit.ValidityIndicator, bool) {
	answer := &kmipkit.ValidateResponse{}
	if !s.send(step, request, answer) {
		return 0, false
	}
	s.note("Validity Indicator: %s", enumName(kmipkit.TagValidityIndicator, uint32(answer.ValidityIndicator)))
	return answer.ValidityIndicator, true
}

// x509Object is the Certificate object with this X.509 certificate.
func x509Object(der []byte) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCertificate,
		kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509),
		kmipkit.Bytes(kmipkit.TagCertificateValue, der))
}

// validateValue is Validate of one X.509 certificate sent in the request.
func (s *session) validateValue(step string, der []byte) (kmipkit.ValidityIndicator, bool) {
	return s.validate(step, &kmipkit.ValidateRequest{Certificates: []*kmipkit.Item{x509Object(der)}})
}

// validateStored is Validate of one certificate of the server.
func (s *session) validateStored(id string) (kmipkit.ValidityIndicator, bool) {
	return s.validate("Validate", &kmipkit.ValidateRequest{UniqueIdentifiers: []kmipkit.ID{kmipkit.TextID(id)}})
}

// altered is a certificate with the last byte of its signature changed.
func altered(der []byte) []byte {
	changed := slices.Clone(der)
	changed[len(changed)-1] ^= 1
	return changed
}

// expectNotValid settles a validation that must not say Valid: the server may
// say anything else, or refuse the certificate. answered is whether the
// validation was, and indicator what it said.
func (s *session) expectNotValid(indicator kmipkit.ValidityIndicator, answered bool) bool {
	// INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
	// connection after it answers Invalid, without saying so. HTTP allows
	// it; what comes next is not what this looks at.
	s.reconnect()
	if answered {
		return s.ensure(indicator != kmipkit.ValidityIndicatorValid,
			"a certificate with its signature altered is Valid")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("the altered certificate: %s refused with %s", s.refusalStep(), s.refusalReason())
	s.forgive()
	return true
}

func validateInRequest(s *session) bool {
	der, ok := localCertificate(localEC("prime256v1"), "kmipkit-interop-validate")
	if !s.localOK(ok) {
		return false
	}
	indicator, ok := s.validateValue("Validate", der)
	if !ok {
		return false
	}
	const ofAltered = "Validate of an altered certificate"
	if indicator == kmipkit.ValidityIndicatorValid {
		return s.expectNotValid(s.validateValue(ofAltered, altered(der)))
	}
	// Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and nothing
	// makes it trust a certificate no authority it knows signed: one it
	// issued, sent back by value, it has to.
	s.note("the server does not hold valid a self-signed certificate it does not know, " +
		"which KMIP leaves to its policy: the certificate sent is one the server " +
		"issued, read with Get")
	commonName := s.newName()
	certificate, ok := s.issued(commonName)
	if !ok {
		return false
	}
	read, ok := s.getCertificate(certificate)
	if !ok {
		return false
	}
	der, ok = localX509ToDER(read)
	if !s.localOK(ok) {
		return false
	}
	indicator, ok = s.validateValue("Validate a certificate the server issued", der)
	if !ok || !s.ensure(indicator == kmipkit.ValidityIndicatorValid,
		"a certificate the server issued, sent in the request, is %s",
		enumName(kmipkit.TagValidityIndicator, uint32(indicator))) {
		return false
	}
	return s.expectNotValid(s.validateValue(ofAltered, altered(der)))
}

func validateOnServer(s *session) bool {
	certificate, ok := s.issued(s.newName())
	if !ok {
		return false
	}
	indicator, ok := s.validateStored(certificate)
	if !ok || !s.ensure(indicator == kmipkit.ValidityIndicatorValid, "a certificate the server issued is %s",
		enumName(kmipkit.TagValidityIndicator, uint32(indicator))) {
		return false
	}
	read, ok := s.getCertificate(certificate)
	if !ok {
		return false
	}
	der, ok := localX509ToDER(read)
	if !s.localOK(ok) {
		return false
	}
	changed, ok := s.register(x509Object(altered(der)), nil)
	if !ok {
		return s.expectNotValid(0, false)
	}
	return s.expectNotValid(s.validateStored(changed))
}

func certificates(s *session) {
	// [operations/certify/a-public-key-subject-as-kmip]
	// The certificate has the subject that was asked for in the Certificate Attributes and the
	// public key of the pair, and a Link to it.
	// KMIP: Certify (6.1.6); Certificate Attributes (4.6).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Attributes>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
	//       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
	//       <CertificateSubjectC type="TextString" value="ES"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Certify", "a public key, subject as KMIP attributes",
		"Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate "+
			"Subject CN, O, C); Get of the certificate and of the public key; compare the subject "+
			"and the key",
		certifyKMIPSubject)
	// [vendor-cosmian/certify-the-subject-in-its-certificate]
	// Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
	// that subject and the public key of the pair.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Attributes>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <TTLV tag="0x540001">
	//         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
	//         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
	//         <CertificateSubjectOU type="TextString" value=""/>
	//         <CertificateSubjectEmail type="TextString" value=""/>
	//         <CertificateSubjectC type="TextString" value="ES"/>
	//         <CertificateSubjectST type="TextString" value=""/>
	//         <CertificateSubjectL type="TextString" value=""/>
	//         <CertificateSubjectUID type="TextString" value=""/>
	//         <CertificateSubjectSerialNumber type="TextString" value=""/>
	//         <CertificateSubjectTitle type="TextString" value=""/>
	//         <CertificateSubjectDC type="TextString" value=""/>
	//         <CertificateSubjectDNQualifier type="TextString" value=""/>
	//         <CertificateIssuerCN type="TextString" value=""/>
	//         <CertificateIssuerO type="TextString" value=""/>
	//         <CertificateIssuerOU type="TextString" value=""/>
	//         <CertificateIssuerEmail type="TextString" value=""/>
	//         <CertificateIssuerC type="TextString" value=""/>
	//         <CertificateIssuerST type="TextString" value=""/>
	//         <CertificateIssuerL type="TextString" value=""/>
	//         <CertificateIssuerUID type="TextString" value=""/>
	//         <CertificateIssuerSerialNumber type="TextString" value=""/>
	//         <CertificateIssuerTitle type="TextString" value=""/>
	//         <CertificateIssuerDC type="TextString" value=""/>
	//         <CertificateIssuerDNQualifier type="TextString" value=""/>
	//       </TTLV>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Certify: the subject in its Certificate Attributes", "a public key",
		"Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with "+
			"Cosmian's extension tag); Get of the certificate and of the public key; compare "+
			"the subject and the key",
		certifyCosmianSubject)
	// [vendor-cosmian/vendor-attribute-requested-validity-days]
	// A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
	// KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Attributes>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <TTLV tag="0x540001">
	//         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
	//         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
	//         <CertificateSubjectOU type="TextString" value=""/>
	//         <CertificateSubjectEmail type="TextString" value=""/>
	//         <CertificateSubjectC type="TextString" value="ES"/>
	//         <CertificateSubjectST type="TextString" value=""/>
	//         <CertificateSubjectL type="TextString" value=""/>
	//         <CertificateSubjectUID type="TextString" value=""/>
	//         <CertificateSubjectSerialNumber type="TextString" value=""/>
	//         <CertificateSubjectTitle type="TextString" value=""/>
	//         <CertificateSubjectDC type="TextString" value=""/>
	//         <CertificateSubjectDNQualifier type="TextString" value=""/>
	//         <CertificateIssuerCN type="TextString" value=""/>
	//         <CertificateIssuerO type="TextString" value=""/>
	//         <CertificateIssuerOU type="TextString" value=""/>
	//         <CertificateIssuerEmail type="TextString" value=""/>
	//         <CertificateIssuerC type="TextString" value=""/>
	//         <CertificateIssuerST type="TextString" value=""/>
	//         <CertificateIssuerL type="TextString" value=""/>
	//         <CertificateIssuerUID type="TextString" value=""/>
	//         <CertificateIssuerSerialNumber type="TextString" value=""/>
	//         <CertificateIssuerTitle type="TextString" value=""/>
	//         <CertificateIssuerDC type="TextString" value=""/>
	//         <CertificateIssuerDNQualifier type="TextString" value=""/>
	//       </TTLV>
	//       <Attribute>
	//         <VendorIdentification type="TextString" value="cosmian"/>
	//         <AttributeName type="TextString" value="requested_validity_days"/>
	//         <AttributeValue type="Integer" value="7"/>
	//       </Attribute>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Vendor Attribute: requested_validity_days", "7 days",
		"Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the "+
			"certificate, which must last 7 days",
		certifyForDays)
	// [vendor-cosmian/vendor-attribute-x509-extension]
	// A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
	// Constraints that were asked for.
	// KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Attributes>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <TTLV tag="0x540001">
	//         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
	//         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
	//         <CertificateSubjectOU type="TextString" value=""/>
	//         <CertificateSubjectEmail type="TextString" value=""/>
	//         <CertificateSubjectC type="TextString" value="ES"/>
	//         <CertificateSubjectST type="TextString" value=""/>
	//         <CertificateSubjectL type="TextString" value=""/>
	//         <CertificateSubjectUID type="TextString" value=""/>
	//         <CertificateSubjectSerialNumber type="TextString" value=""/>
	//         <CertificateSubjectTitle type="TextString" value=""/>
	//         <CertificateSubjectDC type="TextString" value=""/>
	//         <CertificateSubjectDNQualifier type="TextString" value=""/>
	//         <CertificateIssuerCN type="TextString" value=""/>
	//         <CertificateIssuerO type="TextString" value=""/>
	//         <CertificateIssuerOU type="TextString" value=""/>
	//         <CertificateIssuerEmail type="TextString" value=""/>
	//         <CertificateIssuerC type="TextString" value=""/>
	//         <CertificateIssuerST type="TextString" value=""/>
	//         <CertificateIssuerL type="TextString" value=""/>
	//         <CertificateIssuerUID type="TextString" value=""/>
	//         <CertificateIssuerSerialNumber type="TextString" value=""/>
	//         <CertificateIssuerTitle type="TextString" value=""/>
	//         <CertificateIssuerDC type="TextString" value=""/>
	//         <CertificateIssuerDNQualifier type="TextString" value=""/>
	//       </TTLV>
	//       <Attribute>
	//         <VendorIdentification type="TextString" value="cosmian"/>
	//         <AttributeName type="TextString" value="x509-extension"/>
	//         <AttributeValue type="ByteString" value="(52 bytes)"/>
	//       </Attribute>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Vendor Attribute: x509-extension", "Basic Constraints",
		"Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic "+
			"Constraints that is critical and has a path length of 0); Get of the certificate, which "+
			"must have it",
		certifyWithExtension)
	// [operations/certify/a-pkcs-10-certificate-request-signed]
	// The certificate has the subject and the public key of a request made here, and the issuer
	// named by the Link signed it.
	// KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
	//     <CertificateRequestValue type="ByteString" value="(bytes)"/>
	//     <Attributes>
	//       <Link>
	//         <LinkType type="Enumeration" value="PrivateKeyLink"/>
	//         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//       </Link>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
		"Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate "+
			"Request Value; Link to the issuer's private key); Get; the subject and the public key "+
			"are those of the request; verify the signature with the issuer's certificate",
		certifyRequest)

	// [operations/certify/a-pkcs-10-certificate-request-signed-2]
	// The certificate has the subject and the public key of a request made here. The server chooses
	// the authority: one that has none refuses.
	// KMIP: Certify (6.1.6).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
	//     <CertificateRequestValue type="ByteString" value="(bytes)"/>
	//   </RequestPayload>
	s.check(areaOperation, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
		"Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); "+
			"Get; the subject and the public key are those of the request",
		certifyRequestAlone)

	// [operations/re-certify/a-certificate-the-server-issued]
	// The new certificate is another one, of the same subject and public key, and is linked to the
	// old one. A server that refuses is asked again with a certificate request.
	// KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReCertify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Re-certify", "a certificate the server issued",
		"Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses "+
			"without one; Get (another certificate with the same subject and public key, or the "+
			"request's); Get Attributes (Link)", reCertifyIssued)

	// [operations/validate/a-certificate-in-the-request]
	// A good certificate is Valid. The same with its signature altered is not.
	// KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Validate"/>
	//   <RequestPayload>
	//     <Certificate>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <CertificateValue type="ByteString" value="(bytes)"/>
	//     </Certificate>
	//   </RequestPayload>
	s.check(areaOperation, "Validate", "a certificate in the request",
		"Validate (Certificate: self-signed, made here, or else one the server issued); "+
			"Validate of the same with its signature altered (must not be Valid)", validateInRequest)
	// [operations/validate/a-certificate-on-the-server]
	// A certificate that the server issued is Valid by its identifier. The same with its signature
	// altered, registered, is not.
	// KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Validate"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Validate", "a certificate on the server",
		"Certify; Validate (Unique Identifier); Get; Register the certificate with its "+
			"signature altered; Validate (its Unique Identifier; must not be Valid)", validateOnServer)
}

// ---- Create Split Key, Join Split Key ------------------------------------------------

// splitMethod is a way of splitting a key, and into how many parts the
// checks split.
type splitMethod struct {
	method    kmipkit.SplitKeyMethod
	label     string
	parts     int32
	threshold int32
}

// XOR needs every part.
var splitMethods = []splitMethod{
	{kmipkit.SplitKeyMethodXOR, "XOR", 3, 3},
	{kmipkit.SplitKeyMethodPolynomialSharingGF2_8, "Polynomial Sharing GF(2^8)", 5, 3},
	{kmipkit.SplitKeyMethodPolynomialSharingGF2_16, "Polynomial Sharing GF(2^16)", 5, 3},
	{kmipkit.SplitKeyMethodPolynomialSharingPrimeField, "Polynomial Sharing Prime Field", 5, 3},
}

// createSplitKey is Create Split Key: AES-256 parts of a new key, or of the
// key of ("": a new one).
func (s *session) createSplitKey(how splitMethod, of string) ([]kmipkit.ID, bool) {
	// No Name: it would be one Name on every part, which a server may refuse
	// as not unique.
	attributes := aes256Attributes()
	created := &kmipkit.CreateSplitKeyResponse{}
	if !s.send("Create Split Key", &kmipkit.CreateSplitKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSplitKey,
		UniqueIdentifier:  idOrNone(of),
		SplitKeyParts:     how.parts,
		SplitKeyThreshold: how.threshold,
		SplitKeyMethod:    how.method,
		Attributes:        attributes,
	}, created) {
		return nil, false
	}
	ids := created.UniqueIdentifiers
	different := map[string]bool{}
	for _, id := range ids {
		s.track(id.Text)
		different[id.Text] = true
	}
	return ids, s.ensure(len(ids) == int(how.parts) && len(different) == len(ids),
		"the server returned %s for %d parts", idsLine(ids), how.parts)
}

// createSplitKeyNew is Create Split Key of a new key, or, with existing, of a
// key created first: each part is a Split Key.
func createSplitKeyNew(how splitMethod, existing bool) checkBody {
	return func(s *session) bool {
		of := ""
		if existing {
			original, ok := s.createAES(256, cipherUsage)
			if !ok {
				return false
			}
			of = original
		}
		ids, ok := s.createSplitKey(how, of)
		if !ok {
			return false
		}
		splitKey := kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSplitKey)
		for i, id := range ids {
			found, ok := s.attribute(id.Text, kmipkit.TagObjectType)
			if !ok {
				return false
			}
			if !s.ensure(itemEqual(found, splitKey), "the Object Type of part %d is %s", i+1, maybeLine(found)) {
				return false
			}
		}
		return true
	}
}

func getSplitKeyParts(how splitMethod) checkBody {
	return func(s *session) bool {
		original, ok := s.createAES(256, cipherUsage)
		if !ok {
			return false
		}
		ids, ok := s.createSplitKey(how, original)
		if !ok {
			return false
		}
		var numbers []int32
		for i, id := range ids {
			object, ok := s.get(id.Text)
			if !ok {
				return false
			}
			if object.Tag != kmipkit.TagSplitKey {
				return s.failWrong("part %d is a %s", i+1, describe(object))
			}
			parts, _ := object.Child(kmipkit.TagSplitKeyParts).AsInteger()
			threshold, _ := object.Child(kmipkit.TagSplitKeyThreshold).AsInteger()
			method := childEnumeration(object, kmipkit.TagSplitKeyMethod)
			if !s.ensure(parts == how.parts && threshold == how.threshold && method == uint32(how.method),
				"part %d says %d parts, threshold %d, %s", i+1, parts, threshold,
				enumName(kmipkit.TagSplitKeyMethod, method)) {
				return false
			}
			number, _ := object.Child(kmipkit.TagKeyPartIdentifier).AsInteger()
			numbers = append(numbers, number)
		}
		slices.Sort(numbers)
		return s.ensure(slices.Equal(numbers, []int32{1, 2, 3}), "the Key Part Identifiers are %s",
			strings.ReplaceAll(fmt.Sprint(numbers), " ", ", "))
	}
}

func joinSplitKey(how splitMethod) checkBody {
	return func(s *session) bool {
		material := kitBytes(13, 32)
		original, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
		if !ok {
			return false
		}
		ids, ok := s.createSplitKey(how, original)
		if !ok {
			return false
		}
		// The last parts, the last one first: as many as the threshold.
		count := min(int(how.threshold), len(ids))
		chosen := make([]kmipkit.ID, count)
		for i := range chosen {
			chosen[i] = ids[len(ids)-1-i]
		}
		joined := &kmipkit.JoinSplitKeyResponse{}
		if !s.send("Join Split Key", &kmipkit.JoinSplitKeyRequest{
			ObjectType:        kmipkit.ObjectTypeSymmetricKey,
			UniqueIdentifiers: chosen,
			Attributes:        aes256Attributes(),
		}, joined) {
			return false
		}
		s.track(joined.UniqueIdentifier.Text)
		key, ok := s.getBytes(joined.UniqueIdentifier.Text)
		if !ok {
			return false
		}
		return s.ensure(bytesEqual(key, material), "the joined key is not the key that was split")
	}
}

func splitKeys(s *session) {
	for _, how := range splitMethods {
		// [operations/create-split-key/new-key]
		// The server makes a key and gives an identifier for each part: every one is a Split Key.
		// It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
		// Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
		// KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
		// 2.1, 2.2.8 in 3.0).
		// It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
		// SplitKeyParts):
		//   <Operation type="Enumeration" value="CreateSplitKey"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SplitKey"/>
		//     <SplitKeyParts type="Integer" value="3"/>
		//     <SplitKeyThreshold type="Integer" value="3"/>
		//     <SplitKeyMethod type="Enumeration" value="XOR"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaOperation, "Create Split Key", fmt.Sprintf("a new key, %s", how.label),
			fmt.Sprintf("Create Split Key (%d parts, threshold %d, %s, AES-256); Get "+
				"Attributes (Object Type) of each part", how.parts, how.threshold, how.label),
			createSplitKeyNew(how, false))
		if how.method == kmipkit.SplitKeyMethodXOR {
			// [operations/create-split-key/an-existing-key-xor]
			// The server splits a key that it has, and gives an identifier for each part: every one
			// is a Split Key.
			// KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
			// and 2.1, 2.2.8 in 3.0).
			// It sends, in KMIP 2.1:
			//   <Operation type="Enumeration" value="CreateSplitKey"/>
			//   <RequestPayload>
			//     <ObjectType type="Enumeration" value="SplitKey"/>
			//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
			//     <SplitKeyParts type="Integer" value="3"/>
			//     <SplitKeyThreshold type="Integer" value="3"/>
			//     <SplitKeyMethod type="Enumeration" value="XOR"/>
			//     <Attributes>
			//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
			//       <CryptographicLength type="Integer" value="256"/>
			//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
			//     </Attributes>
			//   </RequestPayload>
			s.check(areaOperation, "Create Split Key", "an existing key, XOR",
				"Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, "+
					"XOR); Get Attributes of each part (Object Type)",
				createSplitKeyNew(how, true))
			// [managed-objects/split-key/get-a-part-that-create-split-key]
			// Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
			// KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1,
			// 6.1.25 in 3.0).
			// It sends, in KMIP 2.1:
			//   <Operation type="Enumeration" value="Get"/>
			//   <RequestPayload>
			//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
			//   </RequestPayload>
			s.check(areaObjectType, "Split Key", "Get a part that Create Split Key made",
				"Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
				getSplitKeyParts(how))
		}
		// [operations/join-split-key/threshold]
		// As many parts as the threshold says make the key that was split, with the same bytes.
		// It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of
		// the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of
		// an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing
		// key, Polynomial Sharing Prime Field.
		// KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
		// It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
		//   <Operation type="Enumeration" value="JoinSplitKey"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaOperation, "Join Split Key",
			fmt.Sprintf("the threshold of the parts of an existing key, %s", how.label),
			fmt.Sprintf("Register (AES-256); Create Split Key (of that key, %d parts, "+
				"threshold %d, %s); Join Split Key (%d parts); Get; compare",
				how.parts, how.threshold, how.label, how.threshold),
			joinSplitKey(how))
	}
}

// ---- Login, Logout, constraints, defaults -------------------------------------------

// ticketCredential is the Credential that is a Ticket.
func ticketCredential(ticket *kmipkit.Item) *kmipkit.Item {
	value := kmipkit.Structure(kmipkit.TagCredentialValue)
	if ticket != nil {
		value.Add(ticket.Clone())
	}
	return kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeTicket),
		value)
}

// createWithTicket is Create on a new connection whose requests carry ticket
// (nil: none) and not the credential of the run, if it has one.
func (s *session) createWithTicket(ticket *kmipkit.Item) bool {
	s.reachAs(reach{noCredential: true})
	defer s.reachAsTheRun()
	if ticket != nil && !s.withCredential(ticketCredential(ticket)) {
		return false
	}
	_, ok := s.createAES(256, cipherUsage)
	return ok
}

// logout is Logout.
func (s *session) logout(ticket *kmipkit.Item) bool {
	return s.send("Logout", &kmipkit.LogoutRequest{Ticket: ticket}, &kmipkit.LogoutResponse{})
}

func loginTicket(s *session) bool {
	if s.createWithTicket(nil) {
		s.note("the server also does it without a Credential (it knows the client by its " +
			"TLS certificate, or asks for none): that it reads the ticket is not proved")
	}
	s.forgive()
	answer := &kmipkit.LoginResponse{}
	if !s.send("Login", &kmipkit.LoginRequest{
		LeaseTime:    kmipkit.Interval(kmipkit.TagLeaseTime, 60),
		RequestCount: ptr[int32](5),
	}, answer) {
		return false
	}
	// A copy: the ticket outlives the connection it came on.
	ticket := answer.Ticket.Clone()
	s.note("ticket of %d bytes", len(childBytes(ticket, kmipkit.TagTicketValue)))
	worked := s.createWithTicket(ticket)
	// Whether Logout works is another check's business.
	if !s.logout(ticket) && worked {
		s.forgive()
	}
	return worked
}

func logoutTicket(s *session) bool {
	answer := &kmipkit.LoginResponse{}
	if !s.send("Login", &kmipkit.LoginRequest{}, answer) {
		return false
	}
	ticket := answer.Ticket.Clone()
	if !s.createWithTicket(ticket) || !s.logout(ticket) {
		return false
	}
	if s.createWithTicket(ticket) {
		return s.failWrong("the ticket still works after Logout")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("after Logout the ticket is refused with %s", s.refusalReason())
	s.forgive()
	return true
}

func delegatedLogin(s *session) bool {
	// Rights: one Right, over the operation Get.
	rights := kmipkit.Structure(kmipkit.TagRights,
		kmipkit.Structure(kmipkit.TagRight,
			kmipkit.Structure(kmipkit.TagOperations,
				kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationGet))))
	return s.send("Delegated Login", &kmipkit.DelegatedLoginRequest{Rights: rights},
		&kmipkit.DelegatedLoginResponse{})
}

// needsServerSettings is what a check that changes the settings of the whole
// server needs: nobody runs it by accident where there are other clients.
var needsServerSettings = []string{"--server-settings"}

// keeping runs body, which changes a setting of the whole server, and leaves
// the server with the one it had, whatever happened in between.
//
// It is read and compared the standard way, always: the flexible one reads an
// answer without what it does not understand, and that would be put back
// without it. What cannot be read cannot be put back, and then nothing is
// changed. It is put back on a connection of its own, since the one of the
// check may be what failed.
func (s *session) keeping(of setting, body func() bool) bool {
	had, err := of.readNow(s.config, wayStandard)
	if err != nil {
		result := classify("read the "+of.what, err)
		if result.kind != outcomeNotInVersion {
			result = notRunOutcome(fmt.Sprintf("the %s of the server cannot be read, so they could not be "+
				"put back (%s)", of.what, result.text))
		}
		s.setFailure(result)
		return false
	}
	done := body()
	left := ""
	// The second time, in case the server takes only that.
	for _, w := range []way{wayStandard, wayFlexible} {
		back := of.writeNow(s.config, w, had)
		now, err := of.readNow(s.config, wayStandard)
		switch {
		case err == nil && itemEqual(now, had):
			return done
		case back != nil:
			left = failure(back).Message
		case err != nil:
			left = failure(err).Message
		default:
			left = "the server says others"
		}
	}
	// Said even if the body failed: somebody has to look at the server.
	s.leftBehind = append(s.leftBehind, fmt.Sprintf("the %s of before, not put back (%s)", of.what, left))
	return s.failWrong("the %s of before were not put back: %s", of.what, left)
}

// setConstraints is Set Constraints.
func (s *session) setConstraints(constraints *kmipkit.Item) bool {
	return s.send("Set Constraints", &kmipkit.SetConstraintsRequest{Constraints: constraints},
		&kmipkit.SetConstraintsResponse{})
}

// getConstraints is Get Constraints.
func (s *session) getConstraints() (*kmipkit.Item, bool) {
	answer := &kmipkit.GetConstraintsResponse{}
	if !s.send("Get Constraints", &kmipkit.GetConstraintsRequest{}, answer) {
		return nil, false
	}
	return answer.Constraints, true
}

func setConstraintsAndBack(s *session) bool {
	objectTypes := []kmipkit.ObjectType{
		kmipkit.ObjectTypeCertificate, kmipkit.ObjectTypeSymmetricKey,
		kmipkit.ObjectTypePublicKey, kmipkit.ObjectTypePrivateKey,
		kmipkit.ObjectTypeSplitKey, kmipkit.ObjectTypeSecretData,
		kmipkit.ObjectTypeOpaqueObject, kmipkit.ObjectTypePGPKey,
		kmipkit.ObjectTypeCertificateRequest,
	}
	types := kmipkit.Structure(kmipkit.TagObjectTypes)
	for _, objectType := range objectTypes {
		types.Add(kmipkit.Enumeration(kmipkit.TagObjectType, objectType))
	}
	constraints := kmipkit.Structure(kmipkit.TagConstraints, kmipkit.Structure(kmipkit.TagConstraint, types))

	var set *kmipkit.Item
	return s.keeping(serverConstraints, func() bool {
		got := false
		if s.setConstraints(constraints) {
			set, got = s.getConstraints()
		}
		return got
	}) && s.ensure(itemEqual(set, constraints), "Get Constraints returned %s", maybeLine(set))
}

func getNoConstraints(s *session) bool {
	// KMIP 3.0, 6.1.28: the constraints being applied, which may be the
	// server's own: any it says.
	constraints, ok := s.getConstraints()
	if !ok {
		return false
	}
	if constraints != nil {
		s.note("%d constraints of the server", len(constraints.Items))
	}
	return true
}

// setDefaults is Set Defaults.
func (s *session) setDefaults(defaults *kmipkit.Item) bool {
	return s.send("Set Defaults", &kmipkit.SetDefaultsRequest{DefaultsInformation: defaults},
		&kmipkit.SetDefaultsResponse{})
}

func setDefaultLength(s *session) bool {
	defaults := kmipkit.Structure(kmipkit.TagDefaultsInformation,
		kmipkit.Structure(kmipkit.TagObjectDefaults,
			kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey),
			kmipkit.Structure(kmipkit.TagAttributes, kmipkit.Integer(kmipkit.TagCryptographicLength, 256))))

	return s.keeping(serverDefaults, func() bool { return s.setDefaults(defaults) })
}

func sessions(s *session) {
	// [operations/login/a-ticket-that-authenticates-later]
	// A Create with the Ticket of the Login as its only Credential is done.
	// It makes 2 checks: Login | Credential.
	// KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
	// 7.40 in 3.0).
	// It sends, in KMIP 2.1, for Login:
	//   <Operation type="Enumeration" value="Login"/>
	//   <RequestPayload>
	//     <LeaseTime type="Interval" value="60"/>
	//     <RequestCount type="Integer" value="5"/>
	//   </RequestPayload>
	s.check(areaOperation, "Login", "a ticket that authenticates later requests",
		"Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, "+
			"Request Count 5); Create with the Ticket as the only Credential", loginTicket)
	s.also(areaBaseObject, "Credential")
	// [operations/logout/the-ticket-stops-working]
	// After the Logout, a Create with the same Ticket is refused.
	// KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
	// 7.40 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Logout"/>
	//   <RequestPayload>
	//     <Ticket>
	//       <TicketType type="Enumeration" value="Login"/>
	//       <TicketValue type="ByteString" value="(32 bytes)"/>
	//     </Ticket>
	//   </RequestPayload>
	s.check(areaOperation, "Logout", "the ticket stops working",
		"Login; Create with the Ticket as the only Credential; Logout (Ticket); the same "+
			"Create (must fail)", logoutTicket)
	// [operations/delegated-login/rights-over-one-operation]
	// The server gives a Ticket for somebody else, with the right to one operation.
	// KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in
	// 2.1, 7.36 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DelegatedLogin"/>
	//   <RequestPayload>
	//     <Rights>
	//       <Right>
	//         <Operations>
	//           <Operation type="Enumeration" value="Get"/>
	//         </Operations>
	//       </Right>
	//     </Rights>
	//   </RequestPayload>
	s.check(areaOperation, "Delegated Login", "rights over one operation",
		"Delegated Login (Rights: Operations [Get])", delegatedLogin)

	// [operations/set-constraints/a-constraint-every-object-of-this]
	// The server gives back the constraint that was set, and after the check has those of before.
	// Only with --server-settings: it changes what every client gets.
	// KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SetConstraints"/>
	//   <RequestPayload>
	//     <Constraints>
	//       <Constraint>
	//         <ObjectTypes>
	//           <ObjectType type="Enumeration" value="Certificate"/>
	//           <ObjectType type="Enumeration" value="SymmetricKey"/>
	//           <ObjectType type="Enumeration" value="PublicKey"/>
	//           <ObjectType type="Enumeration" value="PrivateKey"/>
	//           <ObjectType type="Enumeration" value="SplitKey"/>
	//           <ObjectType type="Enumeration" value="SecretData"/>
	//           <ObjectType type="Enumeration" value="OpaqueObject"/>
	//           <ObjectType type="Enumeration" value="PGPKey"/>
	//           <ObjectType type="Enumeration" value="CertificateRequest"/>
	//         </ObjectTypes>
	//       </Constraint>
	//     </Constraints>
	//   </RequestPayload>
	s.checkIf(areaOperation, "Set Constraints",
		"a constraint every object of this suite satisfies, then those of before",
		"Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; "+
			"Set Constraints (those of before, none or else empty); Get Constraints",
		needsServerSettings, setConstraintsAndBack)
	// [operations/get-constraints/with-no-constraints-set]
	// The server answers, with its constraints or with none.
	// KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetConstraints"/>
	//   <RequestPayload/>
	s.check(areaOperation, "Get Constraints", "with no constraints set by the client", "Get Constraints",
		getNoConstraints)

	// [operations/set-defaults/a-default-cryptographic-length]
	// The server takes a default length for the symmetric keys, and after the check has the
	// defaults of before. Only with --server-settings: it changes what every client gets.
	// KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
	// 2.1, 7.12 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SetDefaults"/>
	//   <RequestPayload>
	//     <DefaultsInformation>
	//       <ObjectDefaults>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicLength type="Integer" value="256"/>
	//         </Attributes>
	//       </ObjectDefaults>
	//     </DefaultsInformation>
	//   </RequestPayload>
	s.checkIf(areaOperation, "Set Defaults", "a default Cryptographic Length for symmetric keys",
		"Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "+
			"Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query "+
			"Defaults Information)",
		needsServerSettings, setDefaultLength)
}

// ---- Operations the server is expected to refuse --------------------------------------

func archive(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	return s.send("Archive", &kmipkit.ArchiveRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ArchiveResponse{})
}

// recoverKey archives first: Recover is for an object that is archived (KMIP
// 2.1, section 6.1.42), and of one that is not a server may say it has
// nothing to recover.
func recoverKey(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	if !s.send("Archive", &kmipkit.ArchiveRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ArchiveResponse{}) {
		return false
	}
	if !s.send("Recover", &kmipkit.RecoverRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.RecoverResponse{}) {
		return false
	}
	_, ok = s.get(id)
	return ok
}

func obtainLease(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	return s.send("Obtain Lease", &kmipkit.ObtainLeaseRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ObtainLeaseResponse{})
}

func getUsageAllocation(s *session) bool {
	// Usage Limits: 1000 objects in total, no count.
	limits := kmipkit.Structure(kmipkit.TagUsageLimits,
		kmipkit.LongInteger(kmipkit.TagUsageLimitsTotal, 1000),
		kmipkit.Enumeration(kmipkit.TagUsageLimitsUnit, kmipkit.UsageLimitsUnitObject))
	id, ok := s.createAESNamed(256, "", limits)
	if !ok {
		return false
	}
	// An allocation is of the use of the key, and a key is used once it is
	// Active: a server may refuse it before.
	if !s.activate(id) {
		return false
	}
	return s.send("Get Usage Allocation", &kmipkit.GetUsageAllocationRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		UsageLimitsCount: 10,
	}, &kmipkit.GetUsageAllocationResponse{})
}

// unknownValue is the answer to a request about an asynchronous request
// nobody made. A server that has the operation either answers or says the
// value is not one of its own (Invalid Asynchronous Correlation Value, the
// reason KMIP gives the operation for that): both pass. Any other refusal
// does not.
func (s *session) unknownValue(answered bool) bool {
	if answered {
		return true
	}
	if s.refusalReason() == "Invalid Asynchronous Correlation Value" {
		s.forgive()
		s.note("the server says the value is not one of its own, as KMIP has it say")
		return true
	}
	return false
}

func cancelUnknown(s *session) bool {
	return s.unknownValue(s.send("Cancel",
		&kmipkit.CancelRequest{AsynchronousCorrelationValue: kitBytes(14, 8)},
		&kmipkit.CancelResponse{}))
}

func pollUnknown(s *session) bool {
	return s.unknownValue(s.send("Poll",
		&kmipkit.PollRequest{AsynchronousCorrelationValue: kitBytes(14, 8)},
		&kmipkit.PollResponse{}))
}

func processUnknown(s *session) bool {
	return s.unknownValue(s.send("Process",
		&kmipkit.ProcessRequest{AsynchronousCorrelationValue: kitBytes(14, 8)},
		&kmipkit.ProcessResponse{}))
}

func queryAsynchronousRequests(s *session) bool {
	return s.send("Query Asynchronous Requests", &kmipkit.QueryAsynchronousRequestsRequest{},
		&kmipkit.QueryAsynchronousRequestsResponse{})
}

func notifyFromClient(s *session) bool {
	return s.send("Notify", &kmipkit.NotifyRequest{
		UniqueIdentifier: kmipkit.TextID("kmipkit-interop-notify"),
		Attributes:       kmipkit.NewAttributes().AddEnumeration(kmipkit.TagState, uint32(kmipkit.StateActive)),
	}, &kmipkit.NotifyResponse{})
}

func putFromClient(s *session) bool {
	return s.send("Put", &kmipkit.PutRequest{
		UniqueIdentifier: kmipkit.TextID("kmipkit-interop-put"),
		PutFunction:      kmipkit.PutFunctionNew,
		Object:           kitSymmetricKey(kitBytes(15, 16), kmipkit.CryptographicAlgorithmAES, 128),
	}, &kmipkit.PutResponse{})
}

func setEndpointRole(s *session) bool {
	agreed := s.send("Set Endpoint Role", &kmipkit.SetEndpointRoleRequest{EndpointRole: kmipkit.EndpointRoleServer},
		&kmipkit.SetEndpointRoleResponse{})
	// If the server agreed, the connection is now the other way round.
	s.reconnect()
	return agreed
}

func pkcs11Initialize(s *session) bool {
	// C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
	// section 11.38). The input is the version of the interface: what the
	// profile sends (PKCS11-M-1).
	return s.send("PKCS#11", &kmipkit.PKCS11Request{Function: uint32(kmipkit.PKCS11FunctionCInitialize), InputParameters: []byte{1}}, &kmipkit.PKCS11Response{})
}

func interopBegin(s *session) bool {
	return s.send("Interop", &kmipkit.InteropRequest{
		InteropFunction:   kmipkit.InteropFunctionBegin,
		InteropIdentifier: "kmipkit-interop",
	}, &kmipkit.InteropResponse{})
}

func unsupported(s *session) {
	// [operations/archive/a-key]
	// The server takes a key to its archive.
	// KMIP: Archive (6.1.4).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Archive"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Archive", "a key", "Create; Archive", archive)
	// [operations/recover/a-key]
	// A key that was archived can be read again after it.
	// KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Recover"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Recover", "a key", "Create; Archive; Recover; Get", recoverKey)
	// [operations/obtain-lease/a-key]
	// The server says for how long the client may keep the key.
	// KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
	// 2.1, 4.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ObtainLease"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Obtain Lease", "a key", "Create; Obtain Lease", obtainLease)
	// [operations/get-usage-allocation/a-key-with-usage-limits]
	// The server lets the client use ten of the thousand objects that the key may protect.
	// KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52
	// in 2.0, 4.59 in 2.1, 4.69 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetUsageAllocation"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <UsageLimitsCount type="LongInteger" value="10"/>
	//   </RequestPayload>
	s.check(areaOperation, "Get Usage Allocation", "a key with Usage Limits",
		"Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)", getUsageAllocation)
	// [operations/cancel/an-unknown-asynchronous-correlation]
	// The server answers, or says that the value is not one of its own: both pass, because nobody
	// made that request.
	// KMIP: Cancel (6.1.5).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Cancel"/>
	//   <RequestPayload>
	//     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
	//   </RequestPayload>
	s.check(areaOperation, "Cancel", "an unknown Asynchronous Correlation Value",
		"Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "+
			"value is not one of its own", cancelUnknown)
	// [operations/poll/an-unknown-asynchronous-correlation]
	// The server answers, or says that the value is not one of its own: both pass, because nobody
	// made that request.
	// KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Poll"/>
	//   <RequestPayload>
	//     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
	//   </RequestPayload>
	s.check(areaOperation, "Poll", "an unknown Asynchronous Correlation Value",
		"Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "+
			"value is not one of its own", pollUnknown)
	// [operations/process/an-unknown-asynchronous-correlation]
	// The server answers, or says that the value is not one of its own: both pass, because nobody
	// made that request.
	// KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Process"/>
	//   <RequestPayload>
	//     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
	//   </RequestPayload>
	s.check(areaOperation, "Process", "an unknown Asynchronous Correlation Value",
		"Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the "+
			"value is not one of its own", processUnknown)
	// [operations/query-asynchronous-requests/all-requests]
	// The server says which asynchronous requests it has, or that it has none.
	// KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
	//   <RequestPayload/>
	s.check(areaOperation, "Query Asynchronous Requests", "all requests",
		"Query Asynchronous Requests with no filter", queryAsynchronousRequests)
	// [operations/notify/sent-by-the-client]
	// Notify is a request of a server. The check says what this one does when a client sends it.
	// KMIP: Notify (6.2.2).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Notify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
	//     <Attributes>
	//       <State type="Enumeration" value="Active"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Notify", "sent by the client",
		"Notify (Unique Identifier, Attributes: State) as a client request", notifyFromClient)
	// [operations/put/sent-by-the-client]
	// Put is a request of a server. The check says what this one does when a client sends it.
	// KMIP: Put (6.2.3).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Put"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
	//     <PutFunction type="Enumeration" value="New"/>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="128"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaOperation, "Put", "sent by the client",
		"Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request", putFromClient)
	// [operations/set-endpoint-role/the-client-asks-to-be-the-server]
	// The server agrees to change places with the client in this connection, so that it can send
	// requests.
	// KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SetEndpointRole"/>
	//   <RequestPayload>
	//     <EndpointRole type="Enumeration" value="Server"/>
	//   </RequestPayload>
	s.check(areaOperation, "Set Endpoint Role", "the client asks to be the server",
		"Set Endpoint Role (Server)", setEndpointRole)
	// [operations/pkcs-11/c-initialize]
	// The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
	// code.
	// KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="PKCS_11"/>
	//   <RequestPayload>
	//     <PKCS_11Function type="Enumeration" value="0x00000001"/>
	//     <PKCS_11InputParameters type="ByteString" value="01"/>
	//   </RequestPayload>
	s.check(areaOperation, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)", pkcs11Initialize)
	// [operations/interop/begin]
	// The server takes the mark of the beginning of an interoperability test.
	// KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Interop"/>
	//   <RequestPayload>
	//     <InteropFunction type="Enumeration" value="Begin"/>
	//     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
	//   </RequestPayload>
	s.check(areaOperation, "Interop", "Begin", "Interop (Begin, an identifier)", interopBegin)
	// Never sent, whatever the options: the server that does it makes invalid
	// the credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
	// [operations/re-provision/never-sent]
	// Never sent, with any option: a server that does it takes away the credential of whoever asks.
	// KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
	// No message here: it is not sent.
	s.notRun(areaOperation, "Re-Provision", "never sent", "nothing",
		"it would make the credential of this run invalid")
}

// checksOperations runs the checks of every operation.
func checksOperations(s *session) {
	discovery(s)
	lifeCycle(s)
	storing(s)
	attributeOperations(s)
	cryptography(s)
	keyDerivationAndRotation(s)
	certificates(s)
	splitKeys(s)
	sessions(s)
	unsupported(s)
}
