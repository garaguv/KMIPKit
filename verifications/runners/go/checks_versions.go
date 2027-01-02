package main

// What each KMIP version defines of its own.
//
// Every other check runs in each version too, in the forms of that version
// (a Name is a structure in 2.x and a Text String in 3.0; the library writes
// the one that is due). Here is what those do not say:
//
//   - every version: that what the server says in a version is of that
//     version, and the two things KMIP does with other means since 3.0, the
//     links and the groups;
//   - since 2.1: the requests a client leaves pending, the defaults read back
//     and what a rotation does to the key it replaces. The other additions of
//     2.1 (Ping, Set Constraints, the Rotate attributes) are with their
//     operation or attribute;
//   - 3.0: the seven operations it adds, users, groups and credentials, its
//     attributes, references by name and key encapsulation.
//
// In a version that does not have a thing the check sends nothing, and its
// outcome is "not in this version".
//
// The counterpart of verifications/runners/rust/src/checks/versions.rs.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func checksVersions(s *session) {
	versionsEvery(s)
	versionsSince21(s)
	versionsRetirement(s)
	versionsCredentials(s)
	versionsUsersAndGroups(s)
	versionsAttributes(s)
	versionsEncapsulation(s)
}

// since ends the check in a version before first, which does not have what.
func (s *session) since(first kmipkit.Version, what string) bool {
	if s.version() < first {
		s.setFailure(outcome{kind: outcomeNotInVersion,
			text: fmt.Sprintf("not in this version: %s does not exist in KMIP %s", what, versionLabel(s.version()))})
		return false
	}
	return true
}

// ---- Every version ---------------------------------------------------------------

func queryOperationsOfTheVersion(s *session) bool {
	answer, ok := s.query("Query", kmipkit.QueryFunctionQueryOperations)
	if !ok {
		return false
	}
	var later []kmipkit.Operation
	if s.version() < kmipkit.Version21 {
		later = append(later, kmipkit.OperationPing, kmipkit.OperationProcess,
			kmipkit.OperationQueryAsynchronousRequests, kmipkit.OperationSetConstraints,
			kmipkit.OperationGetConstraints, kmipkit.OperationSetDefaults)
	}
	if s.version() < kmipkit.Version30 {
		later = append(later, kmipkit.OperationCreateCredential, kmipkit.OperationCreateGroup,
			kmipkit.OperationCreateUser, kmipkit.OperationDeactivate, kmipkit.OperationDecapsulate,
			kmipkit.OperationEncapsulate, kmipkit.OperationObliterate)
	}
	var wrong []string
	for _, listed := range answer.Operations {
		if slices.Contains(later, listed) {
			wrong = append(wrong, enumName(kmipkit.TagOperation, uint32(listed)))
		}
	}
	s.note("%d operations listed", len(answer.Operations))
	return s.ensure(len(answer.Operations) > 0, "no operations") &&
		s.ensure(len(wrong) == 0, "lists operations KMIP %s does not have: %s",
			versionLabel(s.version()), strings.Join(wrong, ", "))
}

func queryObjectsOfTheVersion(s *session) bool {
	answer, ok := s.query("Query", kmipkit.QueryFunctionQueryObjects)
	if !ok {
		return false
	}
	var later []kmipkit.ObjectType
	if s.version() < kmipkit.Version30 {
		later = append(later, kmipkit.ObjectTypeUser, kmipkit.ObjectTypeGroup,
			kmipkit.ObjectTypePasswordCredential, kmipkit.ObjectTypeDeviceCredential,
			kmipkit.ObjectTypeOneTimePasswordCredential, kmipkit.ObjectTypeHashedPasswordCredential)
	}
	var wrong []string
	for _, listed := range answer.ObjectTypes {
		if slices.Contains(later, listed) {
			wrong = append(wrong, enumName(kmipkit.TagObjectType, uint32(listed)))
		}
	}
	s.note("%d object types listed", len(answer.ObjectTypes))
	return s.ensure(len(answer.ObjectTypes) > 0, "no object types") &&
		s.ensure(len(wrong) == 0, "lists object types KMIP %s does not have: %s",
			versionLabel(s.version()), strings.Join(wrong, ", "))
}

// attributesOfTheVersion: the standard way, the library refuses an answer
// with an attribute the version does not have, or has otherwise; the flexible
// way, it keeps those apart and the check says which they are.
func attributesOfTheVersion(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	answer := &kmipkit.GetAttributesResponse{}
	if !s.send("Get Attributes", &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID(id)}, answer) {
		return false
	}
	if len(answer.UnreadAttributes) > 0 {
		unread := make([]string, len(answer.UnreadAttributes))
		for i, attribute := range answer.UnreadAttributes {
			unread[i] = tagLabel(attribute.Tag)
		}
		s.note("could not be read: %s", strings.Join(unread, ", "))
	}
	s.note("%d attributes read", answer.Attributes.Len())
	return s.ensure(answer.Attributes.Len() > 0, "Get Attributes returns no attribute")
}

func linksOfAPair(s *session) bool {
	private, public, ok := s.createKeyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0, signUsage, verifyUsage)
	return ok && s.expectLink(private, kmipkit.LinkTypePublicKeyLink, public) &&
		s.expectLink(public, kmipkit.LinkTypePrivateKeyLink, private)
}

func locateByGroup(s *session) bool {
	var group *kmipkit.Item
	if s.version() >= kmipkit.Version30 {
		id, ok := s.createGroup()
		if !ok {
			return false
		}
		group = kmipkit.Reference(kmipkit.TagGroupLink, id)
	} else {
		group = kmipkit.Text(kmipkit.TagObjectGroup, s.newName())
	}
	var members []string
	for range 2 {
		member, ok := s.createAESNamed(256, "", group)
		if !ok {
			return false
		}
		members = append(members, member)
	}
	outside, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	answer := &kmipkit.LocateResponse{}
	if !s.send("Locate", &kmipkit.LocateRequest{Attributes: kmipkit.NewAttributes().Add(group)}, answer) {
		return false
	}
	var found []string
	for _, id := range answer.UniqueIdentifiers {
		found = append(found, id.Text)
	}
	return s.ensure(len(found) == 2 && slices.Contains(found, members[0]) &&
		slices.Contains(found, members[1]) && !slices.Contains(found, outside),
		"Locate (the group) found %d objects, not the 2 in it", len(found))
}

func getByName(s *session) bool {
	if !s.since(kmipkit.Version30, "Name Reference") {
		return false
	}
	name := s.newName()
	id, ok := s.createAESNamed(256, name, nil)
	if !ok {
		return false
	}
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID(name)}, got) {
		return false
	}
	return s.ensure(got.UniqueIdentifier.Text == id, "Get returned %s for the Name of %s",
		got.UniqueIdentifier.Text, id)
}

func versionsEvery(s *session) {
	// [versions/query-operations-only-operations]
	// The server says only operations that exist in the version of KMIP of the request.
	// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryOperations"/>
	//   </RequestPayload>
	s.check(areaVersion, "Query Operations: only operations of the version", "the answer in this version",
		"Query (Query Operations)", queryOperationsOfTheVersion)
	// [versions/query-objects-only-object-types]
	// The server says only types of object that exist in the version of KMIP of the request.
	// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryObjects"/>
	//   </RequestPayload>
	s.check(areaVersion, "Query Objects: only object types of the version", "the answer in this version",
		"Query (Query Objects)", queryObjectsOfTheVersion)
	// [versions/get-attributes-every-attribute-as]
	// Every attribute that the server gives of a key exists in the version of KMIP of the request,
	// and has the type that KMIP says.
	// KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaVersion, "Get Attributes: every attribute as the version defines it",
		"all those of a symmetric key", "Create (AES-256); Get Attributes with no Attribute Reference",
		attributesOfTheVersion)
	// [versions/links-link-2-0-2-1-an-attribute]
	// Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
	// attribute for each type of link.
	// KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link (4.35.16
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="Link"/>
	//   </RequestPayload>
	s.check(areaVersion, "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
		"between the keys of a pair",
		"Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)", linksOfAPair)
	// [versions/groups-object-group-2-0-2-1-group-link-3]
	// Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x, and
	// in 3.0 by a Group Link to a group that exists.
	// KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in 2.0,
	// 6.1.28 in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <ObjectGroup type="TextString" value="$NAME_0"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaVersion, "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
		"Locate finds the objects of a group",
		"Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group)",
		locateByGroup)
	// [versions/unique-identifier-a-name-reference-3-0]
	// In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get gives
	// that object.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
	//   </RequestPayload>
	s.check(areaVersion, "Unique Identifier: a Name Reference (3.0)", "Get of an object by its Name",
		"Create (AES-256, Name); Get (Unique Identifier: a Name Reference)", getByName)
}

// ---- Since KMIP 2.1 --------------------------------------------------------------

// pendingCreate is Create with the Asynchronous Indicator Mandatory: the name
// of the key and the Asynchronous Correlation Value of the pending request.
func (s *session) pendingCreate() (name string, correlation []byte, ok bool) {
	client := s.connection()
	if client == nil {
		return "", nil, false
	}
	name = s.newName()
	created := &kmipkit.CreateResponse{}
	err := client.SendWith(ctx, batchCreate(256, name, cipherUsage), created,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorMandatory})
	if err == nil {
		s.track(created.UniqueIdentifier.Text)
		return "", nil, s.failWrong("the server performed the request synchronously, with no " +
			"Asynchronous Correlation Value")
	}
	if failure(err).Kind != kmipkit.StatusPending {
		return "", nil, s.settle("Create (asynchronous)", err)
	}
	return name, failure(err).CorrelationValue, true
}

// finish waits for a pending Create with Poll and tracks its key, found by
// its name, whatever Poll says. The last answer must be that of the Create
// (KMIP 2.1 §6.1.38), with the same key. It gives how many times Poll said it
// was still pending.
func (s *session) finish(name string, correlation []byte) (pending int, ok bool) {
	ended, unfinished := false, false
	var objectType uint32
	var id string
	for {
		client := s.connection()
		if client == nil {
			break
		}
		answer, err := client.Poll(ctx, &kmipkit.PollRequest{AsynchronousCorrelationValue: correlation})
		if err == nil {
			var isType, isID bool
			objectType, isType = itemsGet(answer.Fields, kmipkit.TagObjectType).AsEnumeration()
			id, isID = itemText(itemsGet(answer.Fields, kmipkit.TagUniqueIdentifier))
			ended = isType && isID
			if !ended {
				s.setFailure(outcomeAt(outcomeLibrary, "Poll", "library error",
					"the response is not that of the Create: it has no Object Type or no Unique Identifier"))
			}
			break
		}
		if failure(err).Kind != kmipkit.StatusPending || pending >= 20 {
			unfinished = failure(err).Kind == kmipkit.StatusPending
			s.settle("Poll", err)
			break
		}
		pending++
		time.Sleep(250 * time.Millisecond)
	}
	found := &kmipkit.LocateResponse{}
	located := s.send("Locate",
		&kmipkit.LocateRequest{Attributes: kmipkit.NewAttributes().AddName(name, 0)}, found)
	if unfinished || !located {
		// The key may be there, or be made later: it is reported as left
		// behind, by its name.
		s.leave(name)
	}
	own := s.trackNamed(found.UniqueIdentifiers, name)
	if !ended || !located || !s.ensure(len(found.UniqueIdentifiers) == 1,
		"Poll ended, and Locate finds %d keys with the Name", len(found.UniqueIdentifiers)) {
		return 0, false
	}
	created := found.UniqueIdentifiers[0].Text
	return pending, s.ensure(objectType == uint32(kmipkit.ObjectTypeSymmetricKey) && id == created,
		"Poll answers with the %s %s, and the key created is %s",
		enumName(kmipkit.TagObjectType, objectType), id, created) &&
		s.ensure(slices.Contains(own, id), "Get Attributes does not give the key that Poll answers with the Name it was created with")
}

// sendThenFinish sends a request about a pending Create and then finishes the
// Create, whatever was answered, so that its key is not left on the server. A
// failure to finish it counts before one of the request.
func (s *session) sendThenFinish(step string, request kmipkit.Request, response kmipkit.Response,
	name string, correlation []byte) (pending int, ok bool) {
	answered := s.send(step, request, response)
	refusal := s.failure
	s.forgive()
	if pending, ok = s.finish(name, correlation); !ok {
		return 0, false
	}
	if !answered {
		s.setFailure(refusal)
	}
	return pending, answered
}

func queryPendingCreate(s *session) bool {
	if !s.since(kmipkit.Version21, "Query Asynchronous Requests") {
		return false
	}
	name, correlation, ok := s.pendingCreate()
	if !ok {
		return false
	}
	listed := &kmipkit.QueryAsynchronousRequestsResponse{}
	if _, ok := s.sendThenFinish("Query Asynchronous Requests", &kmipkit.QueryAsynchronousRequestsRequest{
		AsynchronousCorrelationValues: kmipkit.Structure(kmipkit.TagAsynchronousCorrelationValues,
			kmipkit.Bytes(kmipkit.TagAsynchronousCorrelationValue, correlation)),
	}, listed, name, correlation); !ok {
		return false
	}
	isCreate := false
	for _, request := range listed.AsynchronousRequests {
		if bytesEqual(childBytes(request, kmipkit.TagAsynchronousCorrelationValue), correlation) {
			isCreate = childEnumeration(request, kmipkit.TagOperation) == uint32(kmipkit.OperationCreate)
			break
		}
	}
	return s.ensure(isCreate, "%d requests are listed, none of them the pending Create",
		len(listed.AsynchronousRequests))
}

func processPendingCreate(s *session) bool {
	if !s.since(kmipkit.Version21, "Process") {
		return false
	}
	name, correlation, ok := s.pendingCreate()
	if !ok {
		return false
	}
	pending, ok := s.sendThenFinish("Process", &kmipkit.ProcessRequest{AsynchronousCorrelationValue: correlation},
		&kmipkit.ProcessResponse{}, name, correlation)
	return ok && s.ensure(pending == 0, "Poll answers Operation Pending after Process")
}

func defaultsReadBack(s *session) bool {
	length := kmipkit.Integer(kmipkit.TagCryptographicLength, 256)
	defaults := kmipkit.Structure(kmipkit.TagDefaultsInformation,
		kmipkit.Structure(kmipkit.TagObjectDefaults,
			kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey),
			kmipkit.Structure(kmipkit.TagAttributes, length)))
	var answer *kmipkit.QueryResponse
	if !s.keeping(serverDefaults, func() bool {
		answered := false
		if s.setDefaults(defaults) {
			answer, answered = s.query("Query", kmipkit.QueryFunctionQueryDefaultsInformation)
		}
		return answered
	}) {
		return false
	}
	found := false
	for _, each := range answer.DefaultsInformation.Children(kmipkit.TagObjectDefaults) {
		types := slices.Concat(each.Children(kmipkit.TagObjectType),
			each.Child(kmipkit.TagObjectTypes).Children(kmipkit.TagObjectType))
		found = found || (slices.ContainsFunc(types, isSymmetricKey) &&
			itemsContain(each.Child(kmipkit.TagAttributes).Children(kmipkit.TagCryptographicLength), length))
	}
	return s.ensure(found, "Query Defaults Information does not return the default that was set")
}

func rotateLatestOfTheReplaced(s *session) bool {
	if !s.since(kmipkit.Version21, "Rotate Latest") {
		return false
	}
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	replacement, ok := s.reKey(id, nil, nil)
	if !ok {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagRotateLatest)
	if !ok {
		return false
	}
	if found != nil {
		s.note("the replaced key has the attribute")
	} else {
		s.note("the replaced key has no Rotate Latest")
	}
	if !s.ensure(!isTrue(found), "Rotate Latest is true on a key that has a replacement") {
		return false
	}
	// A server without the attribute does not say which is the latest.
	latest, ok := s.attribute(replacement, kmipkit.TagRotateLatest)
	return ok && s.ensure(isTrue(latest), "Rotate Latest is not true on the replacement either")
}

func versionsSince21(s *session) {
	// [operations/query-asynchronous-requests/a-pending-create-is-listed]
	// A Create that the server left for later is in its list, by the value it gave, and Poll gives
	// its answer.
	// KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0, 6.1.38
	// in 2.1, 6.1.45 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaOperation, "Query Asynchronous Requests", "a pending Create is listed",
		"Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous "+
			"Correlation Value); Poll, whose answer must be that of the Create",
		queryPendingCreate)
	// [operations/process/a-pending-create]
	// A Create that the server left for later is done when Process asks for it: Poll gives its
	// answer at once.
	// KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaOperation, "Process", "a pending Create",
		"Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the "+
			"Create, and not Operation Pending",
		processPendingCreate)
	// [operations/set-defaults/query-defaults-information-returns]
	// Query says the default that was set, and after the check those of before. Only with
	// --server-settings: it changes what every client gets.
	// KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1,
	// 6.1.47 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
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
	s.checkIf(areaOperation, "Set Defaults", "Query Defaults Information returns them",
		"Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic "+
			"Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); "+
			"Query (Query Defaults Information)",
		needsServerSettings, defaultsReadBack)
	// [attributes/rotate-latest]
	// After a Re-key, Rotate Latest is true on the new key and not on the one it takes the place
	// of.
	// KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="RotateLatest"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Rotate Latest", "not true on the key that was replaced",
		"Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
		rotateLatestOfTheReplaced)
}

// ---- KMIP 3.0: Deactivate, Obliterate --------------------------------------------

func queryCredentialInformation(s *session) bool {
	if !s.since(kmipkit.Version30, "Query Credential Information") {
		return false
	}
	_, ok := s.query("Query", kmipkit.QueryFunctionQueryCredentialInformation)
	return ok
}

// deactivate is Deactivate with this reason (nil: none).
func (s *session) deactivate(id string, reason *kmipkit.Item) bool {
	return s.send("Deactivate", &kmipkit.DeactivateRequest{UniqueIdentifier: kmipkit.TextID(id),
		DeactivationReason: reason}, &kmipkit.DeactivateResponse{})
}

func deactivateActive(s *session) bool {
	if !s.since(kmipkit.Version30, "Deactivate") {
		return false
	}
	id, ok := s.activeAES(256, cipherUsage)
	return ok && s.deactivate(id, nil) && s.expectState(id, kmipkit.StateDeactivated)
}

func deactivationReason(s *session) bool {
	if !s.since(kmipkit.Version30, "Deactivation Reason") {
		return false
	}
	id, ok := s.activeAES(256, cipherUsage)
	if !ok || !s.deactivate(id, kmipkit.Structure(kmipkit.TagDeactivationReason,
		kmipkit.Enumeration(kmipkit.TagDeactivationReasonCode, kmipkit.DeactivationReasonCodeUsageLimit),
		kmipkit.Text(kmipkit.TagDeactivationMessage, "kmipkit interoperability test"))) {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagDeactivationReason)
	return ok && s.ensure(childEnumeration(found, kmipkit.TagDeactivationReasonCode) ==
		uint32(kmipkit.DeactivationReasonCodeUsageLimit),
		"Get Attributes does not return the Deactivation Reason that was given")
}

func obliteratePreActive(s *session) bool {
	if !s.since(kmipkit.Version30, "Obliterate") {
		return false
	}
	id, ok := s.createAES(256, cipherUsage)
	if !ok || !s.send("Obliterate", &kmipkit.ObliterateRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ObliterateResponse{}) {
		return false
	}
	if _, ok := s.attribute(id, kmipkit.TagState); ok {
		return s.failWrong("Get Attributes still answers for the object after Obliterate")
	}
	if !s.wasRefused() {
		return false
	}
	reason := s.refusalReason()
	s.forgive()
	s.note("Get Attributes after Obliterate: %s", reason)
	return s.ensure(reason == "Object Not Found" || reason == "Item Not Found",
		"the object is refused with %s, not as one that is not there", reason)
}

func versionsRetirement(s *session) {
	// [operations/query/query-credential-information]
	// The server says which credentials it takes.
	// KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
	// 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
	//   </RequestPayload>
	s.check(areaOperation, "Query", "Query Credential Information", "Query with Query Credential Information",
		queryCredentialInformation)
	// [operations/deactivate/an-active-key]
	// An Active key is Deactivated after it, with no reason given.
	// KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Deactivate"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Deactivate", "an Active key",
		"Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)", deactivateActive)
	// [attributes/deactivation-reason]
	// The key keeps the reason that the Deactivate gave.
	// KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Deactivate"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <DeactivationReason>
	//       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
	//       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
	//     </DeactivationReason>
	//   </RequestPayload>
	s.check(areaAttribute, "Deactivation Reason", "set by the server: the one Deactivate gave",
		"Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason)",
		deactivationReason)
	// [operations/obliterate/a-pre-active-key]
	// After it nothing is left of the key: Get Attributes does not find it, as it finds the record
	// of one that was destroyed.
	// KMIP: Obliterate (6.1.41 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Obliterate"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaOperation, "Obliterate", "a Pre-Active key",
		"Create; Obliterate; Get Attributes (State), which must not find the object", obliteratePreActive)
}

// ---- KMIP 3.0: credentials, users, groups ----------------------------------------

func (s *session) createCredential(credentialType kmipkit.CredentialType, credential *kmipkit.Item) (string, bool) {
	created := &kmipkit.CreateCredentialResponse{}
	if !s.send("Create Credential", &kmipkit.CreateCredentialRequest{CredentialType: credentialType,
		Credential: credential}, created) {
		return "", false
	}
	s.trackSystem(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

func passwordCredential(password string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagPasswordCredential, kmipkit.Text(kmipkit.TagPassword, password))
}

// createPassword is Create Credential: a password nobody else has, of no use
// after the check.
func (s *session) createPassword() (string, bool) {
	return s.createCredential(kmipkit.CredentialTypePassword, passwordCredential(s.newName()))
}

// createGroup is Create Group, with a name.
func (s *session) createGroup() (string, bool) {
	created := &kmipkit.CreateGroupResponse{}
	if !s.send("Create Group", &kmipkit.CreateGroupRequest{
		Attributes: kmipkit.NewAttributes().AddName(s.newName(), 0)}, created) {
		return "", false
	}
	s.trackSystem(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// createUser is Create User, with a name and this credential.
func (s *session) createUser(credential string) (string, bool) {
	created := &kmipkit.CreateUserResponse{}
	if !s.send("Create User", &kmipkit.CreateUserRequest{
		Attributes: kmipkit.NewAttributes().AddName(s.newName(), 0).
			Add(kmipkit.Reference(kmipkit.TagCredentialLink, credential))}, created) {
		return "", false
	}
	s.trackSystem(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// expectType fails unless the Object Type of id is expected.
func (s *session) expectType(id string, expected kmipkit.ObjectType) bool {
	found, ok := s.attribute(id, kmipkit.TagObjectType)
	return ok && s.ensure(isEnumeration(found, uint32(expected)), "the Object Type is not %s",
		enumName(kmipkit.TagObjectType, uint32(expected)))
}

// expectLinked fails unless the attribute tag of id is a reference to linked.
func (s *session) expectLinked(id string, tag kmipkit.Tag, linked, what string) bool {
	found, ok := s.attribute(id, tag)
	if !ok {
		return false
	}
	text, _ := itemText(found)
	return s.ensure(text == linked, "Get Attributes does not return the link to the %s", what)
}

func createCredentialOf(credentialType kmipkit.CredentialType, objectType kmipkit.ObjectType,
	credential *kmipkit.Item) checkBody {
	return func(s *session) bool {
		if !s.since(kmipkit.Version30, "Create Credential") {
			return false
		}
		id, ok := s.createCredential(credentialType, credential)
		return ok && s.expectType(id, objectType)
	}
}

func createCertificateCredential(s *session) bool {
	if !s.since(kmipkit.Version30, "Create Credential") {
		return false
	}
	der, worked := localCertificate(localRSA(), "kmipkit-interop-user")
	if !s.localOK(worked) {
		return false
	}
	id, ok := s.createCredential(kmipkit.CredentialTypeCertificate, objCertificateObject(der))
	return ok && s.expectType(id, kmipkit.ObjectTypeCertificate)
}

func versionsCredentials(s *session) {
	kinds := []struct {
		row, variant   string
		credentialType kmipkit.CredentialType
		objectType     kmipkit.ObjectType
		credential     *kmipkit.Item
	}{
		{"Password Credential", "a password", kmipkit.CredentialTypePassword,
			kmipkit.ObjectTypePasswordCredential, passwordCredential("kmipkit-interop-password")},
		{"Device Credential", "a device", kmipkit.CredentialTypeDevice, kmipkit.ObjectTypeDeviceCredential,
			kmipkit.Structure(kmipkit.TagDeviceCredential,
				kmipkit.Text(kmipkit.TagDeviceSerialNumber, "kmipkit-interop-serial"),
				kmipkit.Text(kmipkit.TagDeviceIdentifier, "kmipkit-interop-device"),
				kmipkit.Text(kmipkit.TagNetworkIdentifier, "kmipkit-interop-network"),
				kmipkit.Text(kmipkit.TagMachineIdentifier, "kmipkit-interop-machine"),
				kmipkit.Text(kmipkit.TagMediaIdentifier, "kmipkit-interop-media"))},
		{"One Time Password Credential", "a one time password (TOTP)", kmipkit.CredentialTypeOneTimePassword,
			kmipkit.ObjectTypeOneTimePasswordCredential,
			kmipkit.Structure(kmipkit.TagOTPCredential,
				kmipkit.Enumeration(kmipkit.TagOTPAlgorithm, kmipkit.OTPAlgorithmTOTP),
				kmipkit.Enumeration(kmipkit.TagOTPDigest, kmipkit.CryptographicAlgorithmHMACSHA1),
				kmipkit.Text(kmipkit.TagOTPSerial, "kmipkit-interop-otp"),
				kmipkit.Bytes(kmipkit.TagOTPSeed, kitBytes(40, 20)),
				kmipkit.Interval(kmipkit.TagOTPInterval, 30),
				kmipkit.Integer(kmipkit.TagOTPDigits, 6))},
		{"Hashed Password Credential", "a hashed password", kmipkit.CredentialTypeHashedPassword,
			kmipkit.ObjectTypeHashedPasswordCredential,
			kmipkit.Structure(kmipkit.TagHashedPasswordCredential,
				kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, kmipkit.HashingAlgorithmSHA256),
				kmipkit.Bytes(kmipkit.TagHashedUsernamePassword, kitBytes(41, 32)),
				kmipkit.Bytes(kmipkit.TagHashedPasswordUsername, kitBytes(42, 32)))},
	}
	for _, kind := range kinds {
		// [operations/create-credential/a-value]
		// The server makes the credential, which is an object of that type.
		// It makes 8 checks: Create Credential: a password | Password Credential: a password |
		// Create Credential: a device | Device Credential: a device | and more.
		// KMIP: Create Credential (6.1.9 in 3.0).
		// It sends, in KMIP 3.0, for Create Credential: a password (in the others change
		// CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
		// HashedPasswordCredential and more):
		//   <Operation type="Enumeration" value="CreateCredential"/>
		//   <RequestPayload>
		//     <CredentialType type="Enumeration" value="Password"/>
		//     <Attributes/>
		//     <PasswordCredential>
		//       <Password type="TextString" value="kmipkit-interop-password"/>
		//     </PasswordCredential>
		//   </RequestPayload>
		s.check(areaOperation, "Create Credential", kind.variant,
			fmt.Sprintf("Create Credential (%s); Get Attributes (Object Type)", kind.row),
			createCredentialOf(kind.credentialType, kind.objectType, kind.credential))
		s.also(areaObjectType, kind.row)
	}
	// [operations/create-credential/a-certificate]
	// The server makes a credential of a certificate, which is an object.
	// KMIP: Create Credential (6.1.9 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="CreateCredential"/>
	//   <RequestPayload>
	//     <CredentialType type="Enumeration" value="Certificate"/>
	//     <Attributes/>
	//     <Certificate>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <CertificateValue type="ByteString" value="(bytes)"/>
	//     </Certificate>
	//   </RequestPayload>
	s.check(areaOperation, "Create Credential", "a certificate",
		"Create Credential (Certificate: X.509); Get Attributes (Object Type)", createCertificateCredential)
}

// userWithAPassword is Create Credential and Create User.
func (s *session) userWithAPassword() (user, credential string, ok bool) {
	if credential, ok = s.createPassword(); !ok {
		return "", "", false
	}
	user, ok = s.createUser(credential)
	return user, credential, ok
}

func createUserWithAPassword(s *session) bool {
	if !s.since(kmipkit.Version30, "Create User") {
		return false
	}
	user, _, ok := s.userWithAPassword()
	return ok && s.expectType(user, kmipkit.ObjectTypeUser)
}

func credentialLink(s *session) bool {
	if !s.since(kmipkit.Version30, "Credential Link") {
		return false
	}
	user, credential, ok := s.userWithAPassword()
	return ok && s.expectLinked(user, kmipkit.TagCredentialLink, credential, "credential")
}

func createGroupNamed(s *session) bool {
	if !s.since(kmipkit.Version30, "Create Group") {
		return false
	}
	group, ok := s.createGroup()
	return ok && s.expectType(group, kmipkit.ObjectTypeGroup)
}

func groupLink(s *session) bool {
	if !s.since(kmipkit.Version30, "Group Link") {
		return false
	}
	group, ok := s.createGroup()
	if !ok {
		return false
	}
	key, ok := s.createAESNamed(256, "", kmipkit.Reference(kmipkit.TagGroupLink, group))
	return ok && s.expectLinked(key, kmipkit.TagGroupLink, group, "group")
}

func versionsUsersAndGroups(s *session) {
	// [operations/create-user/with-a-password]
	// The server makes a user with that credential, which is an object of the type User.
	// It makes 2 checks: Create User | User.
	// KMIP: Create User (6.1.13 in 3.0).
	// It sends, in KMIP 3.0, for Create User:
	//   <Operation type="Enumeration" value="CreateUser"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name type="TextString" value="$NAME_0"/>
	//       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Create User", "with a password",
		"Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes "+
			"(Object Type)",
		createUserWithAPassword)
	s.also(areaObjectType, "User")
	// [attributes/credential-link]
	// A user has the link to the credential it was made with.
	// KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="CreateUser"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name type="TextString" value="$NAME_0"/>
	//       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Credential Link", "set by the client when a user is created",
		"Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes "+
			"(Credential Link)",
		credentialLink)
	// [operations/create-group/with-a-name]
	// The server makes a group, which is an object of the type Group.
	// It makes 2 checks: Create Group | Group.
	// KMIP: Create Group (6.1.10 in 3.0).
	// It sends, in KMIP 3.0, for Create Group:
	//   <Operation type="Enumeration" value="CreateGroup"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name type="TextString" value="$NAME_0"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaOperation, "Create Group", "with a Name", "Create Group (Name); Get Attributes (Object Type)",
		createGroupNamed)
	s.also(areaObjectType, "Group")
	// [attributes/group-link]
	// A key has the link to the group it was made in.
	// KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Group Link", "set by the client when a key is created",
		"Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)", groupLink)
}

// ---- KMIP 3.0: attributes ----------------------------------------------------------

// expectCount fails unless the counter tag of id is expected.
func (s *session) expectCount(id string, tag kmipkit.Tag, expected int64) bool {
	found, ok := s.attribute(id, tag)
	if !ok {
		return false
	}
	count, ok := found.AsLongInteger()
	return s.ensure(ok, "Get Attributes does not return the attribute, which a key always has") &&
		s.ensure(count == expected, "the count is %d, expected %d", count, expected)
}

func objectClassByDefault(s *session) bool {
	if !s.since(kmipkit.Version30, "Object Class") {
		return false
	}
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagObjectClass)
	return ok && s.ensure(isEnumeration(found, uint32(kmipkit.ObjectClassUser)), "the Object Class is not User")
}

func encryptCounter(s *session) bool {
	if !s.since(kmipkit.Version30, "Encrypt Counter") {
		return false
	}
	id, ok := s.activeAES(256, cipherUsage)
	if !ok || !s.expectCount(id, kmipkit.TagEncryptCounter, 0) {
		return false
	}
	for i, nonce := range []byte{46, 47} {
		if !s.send("Encrypt", &kmipkit.EncryptRequest{
			UniqueIdentifier:        kmipkit.TextID(id),
			CryptographicParameters: gcm(),
			Data:                    kmipkit.DataBytes(kitBytes(43, 16)),
			IVCounterNonce:          kitBytes(nonce, 12),
		}, &kmipkit.EncryptResponse{}) || !s.expectCount(id, kmipkit.TagEncryptCounter, int64(i+1)) {
			return false
		}
	}
	return true
}

func decryptCounter(s *session) bool {
	if !s.since(kmipkit.Version30, "Decrypt Counter") {
		return false
	}
	id, ok := s.createAES(256, cipherUsage)
	return ok && s.expectCount(id, kmipkit.TagDecryptCounter, 0)
}

// signWith is Sign: the signature.
func (s *session) signWith(private string, data []byte, parameters kmipkit.ItemSource) ([]byte, bool) {
	signed := &kmipkit.SignResponse{}
	if !s.send("Sign", (&kmipkit.SignRequest{UniqueIdentifier: kmipkit.TextID(private), Data: kmipkit.DataBytes(data)}).
		WithCryptographicParameters(parameters), signed) {
		return nil, false
	}
	return signed.SignatureData, true
}

// verifyWith is Signature Verify: what it says of the signature.
func (s *session) verifyWith(step, public string, data, signature []byte,
	parameters kmipkit.ItemSource) (kmipkit.ValidityIndicator, bool) {
	verified := &kmipkit.SignatureVerifyResponse{}
	ok := s.send(step, (&kmipkit.SignatureVerifyRequest{UniqueIdentifier: kmipkit.TextID(public), Data: kmipkit.DataBytes(data), SignatureData: signature}).
		WithCryptographicParameters(parameters), verified)
	return verified.ValidityIndicator, ok
}

func pkcs1WithSHA256() *kmipkit.Item {
	return kitPadded(kmipkit.CryptographicAlgorithmRSA, kmipkit.PaddingMethodPKCS1V1_5, kmipkit.HashingAlgorithmSHA256)
}

func (s *session) rsaSigningPair() (private, public string, ok bool) {
	return s.keyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0, signUsage, verifyUsage)
}

func signCounter(s *session) bool {
	if !s.since(kmipkit.Version30, "Sign Counter") {
		return false
	}
	private, _, ok := s.rsaSigningPair()
	if !ok || !s.expectCount(private, kmipkit.TagSignCounter, 0) {
		return false
	}
	_, ok = s.signWith(private, kitBytes(44, 32), pkcs1WithSHA256())
	return ok && s.expectCount(private, kmipkit.TagSignCounter, 1)
}

func signatureVerifyCounter(s *session) bool {
	if !s.since(kmipkit.Version30, "Signature Verify Counter") {
		return false
	}
	private, public, ok := s.rsaSigningPair()
	if !ok {
		return false
	}
	data := kitBytes(44, 32)
	signature, ok := s.signWith(private, data, pkcs1WithSHA256())
	if !ok || !s.ensure(signature != nil, "no Signature Data") ||
		!s.expectCount(public, kmipkit.TagSignatureVerifyCounter, 0) {
		return false
	}
	validity, ok := s.verifyWith("Signature Verify", public, data, signature, pkcs1WithSHA256())
	return ok && s.ensure(validity == kmipkit.ValidityIndicatorValid, "the signature is %s",
		maybeEnum(kmipkit.TagValidityIndicator, uint32(validity))) &&
		s.expectCount(public, kmipkit.TagSignatureVerifyCounter, 1)
}

func certifyCounter(s *session) bool {
	if !s.since(kmipkit.Version30, "Certify Counter") {
		return false
	}
	// KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
	_, public, ok := s.createKeyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0, signUsage, verifyUsage)
	return ok && s.expectCount(public, kmipkit.TagCertifyCounter, 0)
}

func nistSecurityCategory(s *session) bool {
	if !s.since(kmipkit.Version30, "NIST Security Category") {
		return false
	}
	// The client says it: KMIP 3.0, 4.39 lets a server that was not told have
	// none.
	pair := &kmipkit.CreateKeyPairResponse{}
	if !s.send("Create Key Pair", &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmMLDSA65)),
		PrivateKeyAttributes: named(s.newName()).Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, signUsage)).
			AddInteger(kmipkit.TagNISTSecurityCategory, 3),
		PublicKeyAttributes: named(s.newName()).Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, verifyUsage)),
	}, pair) {
		return false
	}
	s.track(pair.PublicKeyUniqueIdentifier.Text)
	s.track(pair.PrivateKeyUniqueIdentifier.Text)
	found, ok := s.attribute(pair.PrivateKeyUniqueIdentifier.Text, kmipkit.TagNISTSecurityCategory)
	if !ok {
		return false
	}
	category, given := found.AsInteger()
	text := "None"
	if given {
		text = fmt.Sprintf("Some(NistSecurityCategory(%d))", category)
	}
	return s.ensure(category == 3, "Get Attributes returns %s, not the category 3", text)
}

func versionsAttributes(s *session) {
	// [attributes/object-class]
	// A key made without an Object Class is of the class User.
	// KMIP: Object Class (4.40 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="ObjectClass"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Object Class", "User, for a key created without it",
		"Create (AES-256); Get Attributes (Object Class)", objectClassByDefault)
	// [attributes/encrypt-counter]
	// The count is 0 for a new key, and goes up by one with each Encrypt.
	// KMIP: Encrypt Counter (4.13.3 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="EncryptCounter"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Encrypt Counter", "goes up with each Encrypt",
		"Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes "+
			"(Encrypt Counter) before and after each: 0, 1, 2",
		encryptCounter)
	// [attributes/decrypt-counter]
	// The count is 0 for a key that decrypted nothing.
	// KMIP: Decrypt Counter (4.13.2 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="DecryptCounter"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Decrypt Counter", "0 for a key never used",
		"Create (AES-256); Get Attributes (Decrypt Counter)", decryptCounter)
	// [attributes/sign-counter]
	// The count is 0 for a new key, and 1 after a Sign.
	// KMIP: Sign Counter (4.13.4 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="SignCounter"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Sign Counter", "goes up with each Sign",
		"Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and "+
			"after: 0, 1", signCounter)
	// [attributes/signature-verify-counter]
	// The count is 0 for a new key, and 1 after a Signature Verify.
	// KMIP: Signature Verify Counter (4.13.5 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Signature Verify Counter", "goes up with each Signature Verify",
		"Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes "+
			"(Signature Verify Counter) before and after: 0, 1",
		signatureVerifyCounter)
	// [attributes/certify-counter]
	// The count is 0 for a key that certified nothing.
	// KMIP: Certify Counter (4.13.1 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="CertifyCounter"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Certify Counter", "0 for a key never used",
		"Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key", certifyCounter)
	// [attributes/nist-security-category]
	// An ML-DSA-65 key says that it is of category 3, as it was made.
	// KMIP: NIST Security Category (4.39 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <Name type="TextString" value="$NAME_0"/>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//       <NISTSecurityCategory type="Integer" value="3"/>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <Name type="TextString" value="$NAME_1"/>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.check(areaAttribute, "NIST Security Category", "3, for ML-DSA-65",
		"Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security "+
			"Category) of the private key",
		nistSecurityCategory)
}

// ---- KMIP 3.0: key encapsulation and post-quantum keys ---------------------------

// kemMechanism is a way of encapsulating a key, with the key pair it takes and
// the bytes it sends to the peer.
type kemMechanism struct {
	variant   string
	algorithm kmipkit.CryptographicAlgorithm
	bits      int32
	kem       kmipkit.KEMAlgorithm
	length    int
}

// What the private and the public key of an encapsulation are for. KMIP has
// no usage of its own for it; these are those of agreeing on a key.
const (
	kemPrivateUsage = kmipkit.CryptographicUsageMaskUnwrapKey | kmipkit.CryptographicUsageMaskDecrypt
	kemPublicUsage  = kmipkit.CryptographicUsageMaskWrapKey | kmipkit.CryptographicUsageMaskEncrypt
)

// sharedSecret is the secret an encapsulation made: 32 bytes for ML-KEM (FIPS
// 203); what RSASVE gives, KMIP does not say how long.
func (s *session) sharedSecret(id string, kem kmipkit.KEMAlgorithm) ([]byte, bool) {
	secret, ok := s.bytesOf(id, kmipkit.ObjectTypeSecretData)
	right := len(secret) > 0
	if kem == kmipkit.KEMAlgorithmMLKEM {
		right = len(secret) == 32
	}
	return secret, ok && s.ensure(right, "a secret of %d bytes", len(secret))
}

// kemPair is Create Key Pair and Activate, for key encapsulation.
func (s *session) kemPair(algorithm kmipkit.CryptographicAlgorithm, bits int32) (private, public string, ok bool) {
	return s.keyPair(algorithm, bits, 0, kemPrivateUsage, kemPublicUsage)
}

func (m kemMechanism) parameters() kmipkit.CryptographicParameters {
	return kmipkit.CryptographicParameters{KEMAlgorithm: m.kem}
}

// encapsulate is Encapsulate: the new secret and what is sent to the peer.
func (s *session) encapsulate(public string, m kemMechanism) (secret string, data []byte, ok bool) {
	answer := &kmipkit.EncapsulateResponse{}
	if !s.send("Encapsulate", (&kmipkit.EncapsulateRequest{UniqueIdentifier: kmipkit.TextID(public)}).
		WithCryptographicParameters(m.parameters()), answer) {
		return "", nil, false
	}
	s.track(answer.UniqueIdentifier.Text)
	return answer.UniqueIdentifier.Text, answer.Data, true
}

func encapsulateAndGet(m kemMechanism) checkBody {
	return func(s *session) bool {
		if !s.since(kmipkit.Version30, "Encapsulate") {
			return false
		}
		_, public, ok := s.kemPair(m.algorithm, m.bits)
		if !ok {
			return false
		}
		id, data, ok := s.encapsulate(public, m)
		if !ok {
			return false
		}
		s.note("%d bytes encapsulated", len(data))
		if !s.ensure(len(data) == m.length, "%d bytes of Data, expected %d", len(data), m.length) {
			return false
		}
		_, ok = s.sharedSecret(id, m.kem)
		return ok
	}
}

func decapsulateAndCompare(m kemMechanism) checkBody {
	return func(s *session) bool {
		if !s.since(kmipkit.Version30, "Decapsulate") {
			return false
		}
		private, public, ok := s.kemPair(m.algorithm, m.bits)
		return ok && s.decapsulates(private, public, m)
	}
}

// decapsulates is Encapsulate and Decapsulate with the keys of a pair: the same
// secret.
func (s *session) decapsulates(private, public string, m kemMechanism) bool {
	sentID, data, ok := s.encapsulate(public, m)
	if !ok {
		return false
	}
	received := &kmipkit.DecapsulateResponse{}
	if !s.send("Decapsulate", (&kmipkit.DecapsulateRequest{UniqueIdentifier: kmipkit.TextID(private), Data: data}).
		WithCryptographicParameters(m.parameters()), received) {
		return false
	}
	s.track(received.UniqueIdentifier.Text)
	receivedID := received.UniqueIdentifier.Text
	if !s.ensure(sentID != receivedID, "Decapsulate answers with the object Encapsulate made") {
		return false
	}
	sent, ok := s.sharedSecret(sentID, m.kem)
	if !ok {
		return false
	}
	recovered, ok := s.sharedSecret(receivedID, m.kem)
	return ok && s.ensure(bytesEqual(sent, recovered), "Decapsulate recovers another secret than Encapsulate made")
}

// postQuantumFormat is a key of a post-quantum pair in a format of KMIP 3.0.
type postQuantumFormat struct {
	family, name string
	algorithm    kmipkit.CryptographicAlgorithm
	seed         int // the bytes of the seed: FIPS 203 and 204
	private      bool
	format       kmipkit.KeyFormatType
}

// made is a key of a new pair, as the server gives it.
func (f postQuantumFormat) made(s *session) bool {
	if !s.since(kmipkit.Version30, f.name) {
		return false
	}
	privateUsage, publicUsage := f.usage()
	id, public, ok := s.keyPair(f.algorithm, 0, 0, privateUsage, publicUsage)
	if !ok {
		return false
	}
	if !f.private {
		id = public
	}
	block, ok := s.getBlock(id, f.format)
	return ok && f.expected(s, block) && f.isThatKey(s, block)
}

func (f postQuantumFormat) usage() (private, public kmipkit.CryptographicUsageMask) {
	if f.family == "ML-KEM" {
		return kemPrivateUsage, kemPublicUsage
	}
	return signUsage, verifyUsage
}

// isThatKey is whether a key block has a key of this kind: the Seed or the Key
// of a Seed Private Key, a PrivateKeyInfo of the algorithm, or its
// SubjectPublicKeyInfo.
func (f postQuantumFormat) isThatKey(s *session, block *kmipkit.Item) bool {
	if f.format == kmipkit.KeyFormatTypeSeedPrivateKey {
		material := kitKeyMaterial(block)
		seed, key := material.Child(kmipkit.TagSeed), childBytes(material, kmipkit.TagKey)
		right := len(key) > 0
		if seed != nil {
			right = len(childBytes(material, kmipkit.TagSeed)) == f.seed
		}
		return s.ensure(right,
			"the Seed Private Key has neither a Seed as long as the standard says nor a Key")
	}
	der, ok := s.blockBytes(block)
	if !ok {
		return false
	}
	known := spkiStarts[f.algorithm]
	if !f.private {
		return s.ensure(bytes.HasPrefix(der, []byte(known.start)) && len(der) == len(known.start)+known.length,
			"it is not a SubjectPublicKeyInfo of the algorithm")
	}
	// SEQUENCE, its length, the version, and the same AlgorithmIdentifier as
	// in the public key.
	algorithm := []byte(known.start[4:17])
	return s.ensure(len(der) > 0 && der[0] == 0x30 &&
		bytes.Contains(der[:min(len(der), 15+len(algorithm))], algorithm),
		"it is not a PrivateKeyInfo of the algorithm")
}

// knownKey is a key pair that everybody has, for Register
// (verifications/fixtures/post-quantum/README.md).
type knownKey struct {
	name       string
	algorithm  kmipkit.CryptographicAlgorithm
	seedLength int
	private    []byte // PKCS#8, with the seed and the key
	public     []byte // SubjectPublicKeyInfo
}

// The bytes of a SubjectPublicKeyInfo of these before the key.
const knownPublicHeader = 22

// read reads the files of the pair where this program was built from: Go
// embeds nothing from out of the module.
func (k *knownKey) read(s *session) bool {
	_, source, _, _ := runtime.Caller(0)
	folder := filepath.Join(filepath.Dir(source), "..", "..", "fixtures", "post-quantum")
	var err error
	if k.private, err = os.ReadFile(filepath.Join(folder, k.name+".key.der")); err == nil {
		k.public, err = os.ReadFile(filepath.Join(folder, k.name+".pub.der"))
	}
	if err != nil {
		return s.failNotRun("the keys of verifications/fixtures/post-quantum cannot be read: " + err.Error())
	}
	return true
}

func (k *knownKey) seed() []byte { return k.private[30 : 30+k.seedLength] }
func (k *knownKey) key() []byte  { return k.private[30+k.seedLength+4:] }

// bits are the sizes of FIPS 203 and 204.
func (k *knownKey) bits(private bool) int32 {
	if private {
		return int32(len(k.key()) * 8)
	}
	return int32((len(k.public) - knownPublicHeader) * 8)
}

func (k *knownKey) block(format kmipkit.KeyFormatType, private bool) *kmipkit.Item {
	der := k.public
	switch {
	case format == kmipkit.KeyFormatTypeSeedPrivateKey:
		// KMIP 3.0, 3.4: with both, more servers take it.
		return makeTransparentBlock(format, kmipkit.Structure(kmipkit.TagKeyMaterial,
			kmipkit.Bytes(kmipkit.TagSeed, k.seed()), kmipkit.Bytes(kmipkit.TagKey, k.key())),
			k.algorithm, k.bits(private))
	case private:
		der = k.private
	case format == kmipkit.KeyFormatTypeRaw:
		der = k.public[knownPublicHeader:]
	}
	return makeKeyBlock(format, der, k.algorithm, k.bits(private))
}

// is tells whether what came back is this key: a server may write it in
// another of the ways its format has, with the seed, the key or both.
func (k *knownKey) is(block *kmipkit.Item, private bool) bool {
	material := kitKeyMaterial(block)
	if material == nil {
		return false
	}
	if material.Type == kmipkit.ItemTypeByteString {
		der, _ := material.AsBytes()
		if private {
			return bytes.Contains(der, k.seed()) || bytes.Contains(der, k.key())
		}
		return bytes.Equal(der, k.public)
	}
	if childEnumeration(block, kmipkit.TagKeyFormatType) != uint32(kmipkit.KeyFormatTypeSeedPrivateKey) {
		return false
	}
	same := func(tag kmipkit.Tag, expected []byte) bool {
		return material.Child(tag) == nil || bytes.Equal(childBytes(material, tag), expected)
	}
	return same(kmipkit.TagSeed, k.seed()) && same(kmipkit.TagKey, k.key())
}

// register registers one key of the pair, for what it is for.
func (k *knownKey) register(s *session, format kmipkit.KeyFormatType, private bool) (string, bool) {
	ofPrivate, ofPublic := signUsage, verifyUsage
	if k.algorithm == kmipkit.CryptographicAlgorithmMLKEM768 {
		ofPrivate, ofPublic = kemPrivateUsage, kemPublicUsage
	}
	tag, usage := kmipkit.TagPublicKey, ofPublic
	if private {
		tag, usage = kmipkit.TagPrivateKey, ofPrivate
	}
	return s.register(makeKey(tag, k.block(format, private)), kitKeyAttributes(k.algorithm, k.bits(private), usage))
}

// used uses a registered private key of the pair with its public key, which is
// registered apart: only the right one fits.
func (k *knownKey) used(s *session, private string) bool {
	public, ok := k.register(s, kmipkit.KeyFormatTypeX509, false)
	if !ok && s.wasRefused() {
		s.forgive()
		public, ok = k.register(s, kmipkit.KeyFormatTypeRaw, false)
	}
	if !ok || !s.activate(private) || !s.activate(public) {
		return false
	}
	if k.algorithm == kmipkit.CryptographicAlgorithmMLKEM768 {
		return s.decapsulates(private, public, kemMechanism{kem: kmipkit.KEMAlgorithmMLKEM})
	}
	return serverSignature(s, private, public, nil, false)
}

func (f postQuantumFormat) registered(s *session) bool {
	if !s.since(kmipkit.Version30, f.name) {
		return false
	}
	known := &knownKey{name: strings.ToLower(f.name), algorithm: f.algorithm, seedLength: f.seed}
	if !known.read(s) {
		return false
	}
	id, ok := known.register(s, f.format, f.private)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, f.format)
	if !ok {
		// What a server may do, and says nothing of the format: that it read
		// the key is told by using it.
		if !f.private || s.refusalReason() != "Not Extractable" {
			return false
		}
		s.forgive()
		if !known.used(s, id) {
			return false
		}
		s.note("the key does not leave the server: proved by its use")
		return true
	}
	return f.expected(s, block) &&
		s.ensure(known.is(block, f.private), "Get returned another key than the one registered")
}

// expected fails the check unless the key block has the format asked.
func (f postQuantumFormat) expected(s *session, block *kmipkit.Item) bool {
	format := childEnumeration(block, kmipkit.TagKeyFormatType)
	return s.ensure(format == uint32(f.format), "the key came as %s", enumName(kmipkit.TagKeyFormatType, format))
}

// postQuantumFormats is the keys of a post-quantum pair in the formats of KMIP
// 3.0: as the server gives those it made, and one it is given.
func postQuantumFormats(s *session) {
	for _, family := range []postQuantumFormat{
		{family: "ML-KEM", name: "ML-KEM-768", algorithm: kmipkit.CryptographicAlgorithmMLKEM768, seed: 64},
		{family: "ML-DSA", name: "ML-DSA-65", algorithm: kmipkit.CryptographicAlgorithmMLDSA65, seed: 32},
	} {
		for _, one := range []struct {
			private bool
			format  kmipkit.KeyFormatType
			title   string
		}{
			{true, kmipkit.KeyFormatTypeSeedPrivateKey, "Seed Private Key"},
			{true, kmipkit.KeyFormatTypePKCS8, "PKCS#8"},
			{false, kmipkit.KeyFormatTypeX509, "X.509"},
		} {
			f := family
			f.private, f.format = one.private, one.format
			row, of, otherwise := f.family+" Public Key: "+one.title, "public", ""
			if f.private {
				row, of = f.family+" Private Key: "+one.title, "private"
				otherwise = "; if it does not leave the server, Sign with it and Signature Verify with its public key"
				if f.family == "ML-KEM" {
					otherwise = "; if it does not leave the server, Encapsulate with its public key and Decapsulate with it"
				}
			}
			// [key-formats/post-quantum/generated]
			// Get gives a key of a pair that the server made in that format, and its bytes are
			// those of a key of that algorithm.
			// It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8
			// | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
			// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and
			// 2.1, 4.29 in 3.0).
			// It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
			// KeyFormatType):
			//   <Operation type="Enumeration" value="Get"/>
			//   <RequestPayload>
			//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
			//     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
			//   </RequestPayload>
			s.check(areaKeyFormat, row, "generated by the server",
				fmt.Sprintf("Create Key Pair (%s); Get the %s key (Key Format Type: %s)", f.name, of, one.title),
				f.made)
			// [key-formats/post-quantum/registered]
			// The server takes a key made elsewhere in that format, and gives it back the same, or
			// uses it as that key if it does not let it out.
			// It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8
			// | ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
			// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26
			// in 2.0 and 2.1, 4.29 in 3.0).
			// It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
			// CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key,
			// KeyFormatType and more):
			//   <Operation type="Enumeration" value="Register"/>
			//   <RequestPayload>
			//     <ObjectType type="Enumeration" value="PrivateKey"/>
			//     <Attributes>
			//       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
			//       <CryptographicLength type="Integer" value="19200"/>
			//       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
			//       <Name type="TextString" value="$NAME_0"/>
			//     </Attributes>
			//     <PrivateKey>
			//       <KeyBlock>
			//         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
			//         <KeyValue>
			//           <KeyMaterial>
			//             <Seed type="ByteString" value="(64 bytes)"/>
			//             <Key type="ByteString" value="(2400 bytes)"/>
			//           </KeyMaterial>
			//         </KeyValue>
			//         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
			//         <CryptographicLength type="Integer" value="19200"/>
			//       </KeyBlock>
			//     </PrivateKey>
			//   </RequestPayload>
			s.check(areaKeyFormat, row, "registered",
				fmt.Sprintf("Register (a %s key of %s, %s); Get (the same)%s", of, f.name, one.title, otherwise),
				f.registered)
		}
	}
}

func signWithContext(s *session) bool {
	if !s.since(kmipkit.Version30, "Context String") {
		return false
	}
	private, public, ok := s.keyPair(kmipkit.CryptographicAlgorithmMLDSA65, 0, 0, signUsage, verifyUsage)
	if !ok {
		return false
	}
	with := func(context string) kmipkit.ItemSource {
		return kmipkit.CryptographicParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmMLDSA65,
			ContextString: []byte(context)}
	}
	data := kitBytes(45, 32)
	signature, ok := s.signWith(private, data, with("kmipkit"))
	if !ok || !s.ensure(signature != nil, "no Signature Data") {
		return false
	}
	same, ok := s.verifyWith("Signature Verify", public, data, signature, with("kmipkit"))
	if !ok || !s.ensure(same == kmipkit.ValidityIndicatorValid, "the signature is %s",
		maybeEnum(kmipkit.TagValidityIndicator, uint32(same))) {
		return false
	}
	const what = "Signature Verify (another Context String)"
	other, ok := s.verifyWith(what, public, data, signature, with("another"))
	return s.expectInvalid(what, ok, other)
}

func versionsEncapsulation(s *session) {
	// The bytes each mechanism sends are fixed: FIPS 203, table 3, and the RSA
	// modulus (SP 800-56B, 7.2.1.2).
	for _, m := range []kemMechanism{
		{"ML-KEM-768", kmipkit.CryptographicAlgorithmMLKEM768, 0, kmipkit.KEMAlgorithmMLKEM, 1088},
		{"RSA-2048, RSASVE", kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KEMAlgorithmRSASVE, 256},
	} {
		// [operations/encapsulate/each-algorithm]
		// With a public key the server makes a new secret, which it keeps, and the data that give
		// it to who has the private one, with the length of that algorithm.
		// It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
		// KMIP: Encapsulate (6.1.22 in 3.0).
		// It sends, in KMIP 3.0, for RSA-2048, RSASVE:
		//   <Operation type="Enumeration" value="Encapsulate"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
		//     </CryptographicParameters>
		//   </RequestPayload>
		s.check(areaOperation, "Encapsulate", m.variant,
			fmt.Sprintf("Create Key Pair (%s); Activate; Encapsulate with the public key (%d bytes of Data); "+
				"Get the new Secret Data", m.variant, m.length),
			encapsulateAndGet(m))
		// [operations/decapsulate/each-algorithm]
		// From the data of an Encapsulate, the private key gives the same secret, in another
		// object.
		// It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
		// KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
		// It sends, in KMIP 3.0, for RSA-2048, RSASVE:
		//   <Operation type="Enumeration" value="Decapsulate"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(32 bytes)"/>
		//   </RequestPayload>
		s.check(areaOperation, "Decapsulate", m.variant,
			fmt.Sprintf("Create Key Pair (%s); Activate; Encapsulate; Decapsulate with the private key; Get "+
				"both Secret Data, which must be two objects with the same secret", m.variant),
			decapsulateAndCompare(m))
	}
	postQuantumFormats(s)
	// [signatures/ml-dsa-65]
	// A signature made with a Context String is Valid with the same one, and is not with another.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
	// 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
	//       <ContextString type="ByteString" value="6B6D69706B6974"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaSignature, "ML-DSA-65", "with a Context String",
		"Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context "+
			"String (valid), then with another",
		signWithContext)
}
