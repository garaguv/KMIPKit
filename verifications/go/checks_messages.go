package main

// What a message can ask for beyond one operation: batches, the ID
// Placeholder, what to do when a request of a batch fails, and the
// Asynchronous Indicator.
//
// The counterpart of verifications/c/checks_messages.c and
// verifications/rust/src/checks/messages.rs.
//
// These checks talk to the batch functions of the binding themselves, so
// they do not use s.send: each request of a batch has its own answer, and a
// check often wants to look at an answer that is a failure without failing.

import (
	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// noSuchObject is an identifier no object has.
const noSuchObject = "kmipkit-interop-no-such-object"

// ---- The answer to one request of a batch ------------------------------------

// An answer to one request of a batch is the error of its receipt: nil if
// the server performed it and its response was filled.

// describeAnswer is an answer in a few words, for notes and messages.
func describeAnswer(answer error) string {
	if answer == nil {
		return "Success"
	}
	f := failure(answer)
	switch f.Kind {
	case kmipkit.StatusServer:
		line := enumName(kmipkit.TagResultStatus, uint32(f.ResultStatus))
		if f.ResultReason != 0 {
			line += ", " + enumName(kmipkit.TagResultReason, uint32(f.ResultReason))
		}
		if f.ResultMessage != "" {
			line += ": " + f.ResultMessage
		}
		return line
	case kmipkit.StatusNotPerformed:
		return "no answer (not performed)"
	case kmipkit.StatusPending:
		return "Operation Pending"
	}
	if f.Message != "" {
		return f.Message
	}
	return "no details"
}

// answerRefused reports whether the server answered the request with a failure
// of its own.
func answerRefused(answer error) bool {
	return answer != nil && failure(answer).Kind == kmipkit.StatusServer
}

// ---- Building and sending a batch ----------------------------------------------

// batchCreate is Create of an AES key with a Name and a Cryptographic Usage
// Mask.
func batchCreate(bits int32, name string, usage kmipkit.CryptographicUsageMask) *kmipkit.CreateRequest {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits).
		AddName(name, 0).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, usage))
	return &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: attributes}
}

// newBatch is a batch for the connection, or nil if there is none.
func (s *session) newBatch() *kmipkit.Batch {
	client := s.connection()
	if client == nil {
		return nil
	}
	return client.NewBatch()
}

// addTo adds a request. One the library cannot write is the failure of the check.
func (s *session) addTo(batch *kmipkit.Batch, request kmipkit.Request, response kmipkit.Response) kmipkit.Receipt {
	receipt, err := batch.Add(request, response)
	if err != nil {
		s.failStep("Batch", err)
	}
	return receipt
}

// sendBatch sends the batch. step names the exchange if it fails.
func (s *session) sendBatch(step string, batch *kmipkit.Batch) (*kmipkit.BatchResults, bool) {
	client := s.connection()
	if client == nil {
		return nil, false
	}
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		if failure(err).ConnectionFailure {
			s.reconnect()
		}
		return nil, s.failStep(step, err)
	}
	return results, true
}

// objectExists reports whether the object exists, by asking for its attributes.
func (s *session) objectExists(id string) bool {
	if _, ok := s.attributes(id); ok {
		return true
	}
	// The library may not be able to read them: by hand, then.
	s.forgive()
	if _, ok := s.allAttributes(id); ok {
		return true
	}
	// Only a server that says that it does not have it tells that it does not:
	// another failure says nothing of the object, and is that of the check.
	if s.wasGone() {
		s.forgive()
	}
	return false
}

// ---- Batches ---------------------------------------------------------------------

func batchSeveralOperations(s *session) bool {
	firstName := s.newName()
	secondName := s.newName()
	batch := s.newBatch()
	if batch == nil {
		return false
	}
	first := &kmipkit.CreateResponse{}
	second := &kmipkit.CreateResponse{}
	queried := &kmipkit.QueryResponse{}
	firstReceipt := s.addTo(batch, batchCreate(256, firstName, cipherUsage), first)
	secondReceipt := s.addTo(batch, batchCreate(128, secondName, cipherUsage), second)
	queryReceipt := s.addTo(batch, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations},
	}, queried)
	results, ok := s.sendBatch("Batch", batch)
	if !ok {
		return false
	}
	count := results.Len()
	if !s.ensure(count == 3, "%d answers for 3 requests", count) {
		return false
	}
	s.track(first.UniqueIdentifier.Text)
	s.track(second.UniqueIdentifier.Text)
	if answer := results.Err(firstReceipt); answer != nil {
		return s.failStep("Create (1st)", answer)
	}
	if answer := results.Err(secondReceipt); answer != nil {
		return s.failStep("Create (2nd)", answer)
	}
	if answer := results.Err(queryReceipt); answer != nil {
		return s.failStep("Query", answer)
	}
	if !s.ensure(len(queried.Operations) > 0, "Query returned no operations") {
		return false
	}
	key, ok := s.getBytes(first.UniqueIdentifier.Text)
	if !ok || !s.ensure(len(key) == 32, "the first key has %d bytes", len(key)) {
		return false
	}
	key, ok = s.getBytes(second.UniqueIdentifier.Text)
	return ok && s.ensure(len(key) == 16, "the second key has %d bytes", len(key))
}

// batchResponseAsJSON is the whole response message of a batch as JSON; false
// if it cannot be had.
func batchResponseAsJSON(results *kmipkit.BatchResults) (string, bool) {
	if json := results.Raw(kmipkit.EncodingJSON); len(json) > 0 {
		return string(json), true
	}
	encoding := kmipkit.EncodingXML
	raw := results.Raw(encoding)
	if len(raw) == 0 {
		encoding = kmipkit.EncodingTTLV
		raw = results.Raw(encoding)
	}
	if len(raw) == 0 {
		return "", false
	}
	message, err := kmipkit.Decode(encoding, raw)
	if err != nil {
		return "", false
	}
	written, err := kmipkit.Encode(message, kmipkit.EncodingJSON)
	if err != nil {
		return "", false
	}
	return string(written), true
}

// batchIDPlaceholder: omitted says whether the ID Placeholder is meant by
// leaving the Unique Identifier out, or written as the enumeration value.
func batchIDPlaceholder(omitted bool) checkBody {
	return func(s *session) bool {
		// 2.x reads a request without it as the ID Placeholder; in 3.0 the
		// placeholder is always written.
		if omitted && s.version() >= kmipkit.Version30 {
			s.setFailure(outcome{kind: outcomeNotInVersion,
				text: "not in this version: KMIP 3.0 requires the Unique Identifier"})
			return false
		}
		name := s.newName()
		batch := s.newBatch()
		if batch == nil {
			return false
		}
		placeholder := kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)
		if omitted {
			placeholder = kmipkit.ID{}
		}
		created := &kmipkit.CreateResponse{}
		activated := &kmipkit.ActivateResponse{}
		key := &kmipkit.GetResponse{}
		createdReceipt := s.addTo(batch, batchCreate(256, name, cipherUsage), created)
		activatedReceipt := s.addTo(batch, &kmipkit.ActivateRequest{UniqueIdentifier: placeholder}, activated)
		gotReceipt := s.addTo(batch, &kmipkit.GetRequest{UniqueIdentifier: placeholder}, key)
		results, ok := s.sendBatch("Batch", batch)
		if !ok {
			return false
		}
		if answer := results.Err(createdReceipt); answer != nil {
			return s.failStep("Create", answer)
		}
		id := created.UniqueIdentifier.Text
		s.track(id)

		if answer := results.Err(activatedReceipt); answer != nil {
			if message, ok := batchResponseAsJSON(results); ok {
				s.note("the response message: `%s`", message)
			}
			return s.failStep("Activate", answer)
		}

		if answer := results.Err(gotReceipt); answer != nil {
			return s.failStep("Get", answer)
		}
		returned := key.UniqueIdentifier.Text
		if !s.ensure(returned == id, "Get returned %s after creating %s", returned, id) {
			return false
		}
		bytes, ok := s.keyBytes(key.Object)
		return s.ensure(ok && len(bytes) == 32, "Get returned %s", describe(key.Object)) &&
			s.expectState(id, kmipkit.StateActive)
	}
}

// batchWithAFailure are the three requests of the checks of the Batch Error
// Continuation Option: Create, Get of an object that does not exist, and
// Create; and the Name of the last key.
type batchWithAFailure struct {
	lastName                  string
	first, failed, last       error
	firstCreated, lastCreated *kmipkit.CreateResponse
}

// sendBatchWithAFailure sends them, with option (0: none) in the header.
func (s *session) sendBatchWithAFailure(option kmipkit.BatchErrorContinuationOption) (batchWithAFailure, bool) {
	firstName := s.newName()
	secondName := s.newName()
	batch := s.newBatch()
	if batch == nil {
		return batchWithAFailure{}, false
	}
	batch.ErrorContinuation = option
	out := batchWithAFailure{lastName: secondName, firstCreated: &kmipkit.CreateResponse{}, lastCreated: &kmipkit.CreateResponse{}}
	firstReceipt := s.addTo(batch, batchCreate(256, firstName, cipherUsage), out.firstCreated)
	missingReceipt := s.addTo(batch, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(noSuchObject)},
		&kmipkit.GetResponse{})
	lastReceipt := s.addTo(batch, batchCreate(256, secondName, cipherUsage), out.lastCreated)
	results, ok := s.sendBatch("Batch", batch)
	if !ok {
		return out, false
	}
	out.first = results.Err(firstReceipt)
	out.failed = results.Err(missingReceipt)
	out.last = results.Err(lastReceipt)
	return out, true
}

// batchStop: option is the Batch Error Continuation Option (0 for none, which
// means Stop too).
func batchStop(option kmipkit.BatchErrorContinuationOption) checkBody {
	return func(s *session) bool {
		sent, ok := s.sendBatchWithAFailure(option)
		if !ok {
			return false
		}
		if sent.first != nil {
			return s.failStep("Create (1st)", sent.first)
		}
		s.track(sent.firstCreated.UniqueIdentifier.Text)
		if sent.last == nil {
			s.track(sent.lastCreated.UniqueIdentifier.Text)
		}
		if !s.ensure(answerRefused(sent.failed), "Get of an object that does not exist: %s",
			describeAnswer(sent.failed)) {
			return false
		}
		s.note("the request after the failure: %s", describeAnswer(sent.last))
		if !s.ensure(answerRefused(sent.last) ||
			(sent.last != nil && failure(sent.last).Kind == kmipkit.StatusNotPerformed),
			"the server did not stop at the request that failed") {
			return false
		}
		found, ok := s.locate(named(sent.lastName), nil, nil)
		if !ok {
			return false
		}
		s.trackNamed(found.UniqueIdentifiers, sent.lastName)
		if !s.ensure(len(found.UniqueIdentifiers) == 0,
			"the server performed the request after the one that failed") {
			return false
		}
		return s.ensure(s.objectExists(sent.firstCreated.UniqueIdentifier.Text),
			"the object created before the failure does not exist")
	}
}

func batchContinue(s *session) bool {
	sent, ok := s.sendBatchWithAFailure(kmipkit.BatchErrorContinuationOptionContinue)
	if !ok {
		return false
	}
	if sent.first == nil {
		s.track(sent.firstCreated.UniqueIdentifier.Text)
	}
	if sent.last == nil {
		s.track(sent.lastCreated.UniqueIdentifier.Text)
	}
	if !s.ensure(answerRefused(sent.failed), "Get of an object that does not exist: %s",
		describeAnswer(sent.failed)) {
		return false
	}
	if sent.first != nil {
		return s.failStep("Create (1st)", sent.first)
	}
	if sent.last != nil {
		return s.failStep("Create (after the failure)", sent.last)
	}
	first, last := sent.firstCreated.UniqueIdentifier.Text, sent.lastCreated.UniqueIdentifier.Text
	if !s.ensure(first != last, "both Create answer with the same Unique Identifier") {
		return false
	}
	for _, created := range []string{first, last} {
		if !s.ensure(s.objectExists(created), "%s was created and does not exist", created) {
			return false
		}
	}
	return true
}

func batchUndo(s *session) bool {
	name := s.newName()
	batch := s.newBatch()
	if batch == nil {
		return false
	}
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionUndo
	created := &kmipkit.CreateResponse{}
	createdReceipt := s.addTo(batch, batchCreate(256, name, cipherUsage), created)
	missingReceipt := s.addTo(batch, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(noSuchObject)},
		&kmipkit.GetResponse{})
	results, ok := s.sendBatch("Batch", batch)
	if !ok {
		return false
	}
	createdAnswer := results.Err(createdReceipt)
	if createdAnswer == nil {
		s.track(created.UniqueIdentifier.Text)
	}
	s.note("the Create that was undone: %s", describeAnswer(createdAnswer))
	failed := results.Err(missingReceipt)
	if !s.ensure(answerRefused(failed), "Get of an object that does not exist: %s", describeAnswer(failed)) {
		return false
	}
	undone := answerRefused(createdAnswer) &&
		failure(createdAnswer).ResultStatus == kmipkit.ResultStatusOperationUndone
	if !s.ensure(undone, "the Create before the failure is answered with %s", describeAnswer(createdAnswer)) {
		return false
	}
	found := &kmipkit.LocateResponse{}
	if !s.send("Locate", &kmipkit.LocateRequest{Attributes: kmipkit.NewAttributes().AddName(name, 0)}, found) {
		return false
	}
	return s.ensure(len(found.UniqueIdentifiers) == 0, "the object of the undone Create still exists")
}

func messageBatches(s *session) {
	// [messages/batch-several-operations-in-one-message]
	// Three requests in one message have three answers, in their order: two keys, of 32 and of 16
	// bytes, and the operations that the server has.
	// KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0 and
	// 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="128"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_1"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryOperations"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch: several operations in one message", "Create, Create and Query",
		"One message with Create (AES-256), Create (AES-128) and Query (Query Operations); "+
			"then Get of each key",
		batchSeveralOperations)

	// [messages/id-placeholder]
	// The requests after a Create, in the same message, are about the key it made though they do
	// not have its identifier: the Get gives that key, and it is Active at the end.
	// It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
	// leaving the Unique Identifier out.
	// KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
	// in 2.1, 11.60 in 3.0).
	// It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
	// (in the others change UniqueIdentifier):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Activate"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch: ID Placeholder",
		"written as the Unique Identifier Enumeration value ID Placeholder",
		"One message with Create (AES-256), Activate and Get, the last two on the ID "+
			"Placeholder; then Get Attributes (State)",
		batchIDPlaceholder(false))
	// [messages/id-placeholder]
	// The requests after a Create, in the same message, are about the key it made though they do
	// not have its identifier: the Get gives that key, and it is Active at the end.
	// It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
	// leaving the Unique Identifier out.
	// KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
	// in 2.1, 11.60 in 3.0).
	// It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
	// (in the others change UniqueIdentifier):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Activate"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch: ID Placeholder", "by leaving the Unique Identifier out",
		"One message with Create (AES-256), Activate and Get, the last two on the ID "+
			"Placeholder; then Get Attributes (State)",
		batchIDPlaceholder(true))

	// [messages/batch-stop]
	// When the second of three requests fails, the third is not done: the first key exists, and
	// nobody finds one with the name of the third.
	// It makes 2 checks: no Batch Error Continuation Option | Stop.
	// KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
	// It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
	// BatchErrorContinuationOption):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_1"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch Error Continuation Option: Stop (and the default)",
		"no Batch Error Continuation Option",
		"One message with Create, Get of an object that does not exist, and Create; then Get "+
			"Attributes of the first key and Locate (the Name of the second, which must find nothing)",
		batchStop(0))
	// [messages/batch-stop]
	// When the second of three requests fails, the third is not done: the first key exists, and
	// nobody finds one with the name of the third.
	// It makes 2 checks: no Batch Error Continuation Option | Stop.
	// KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
	// It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
	// BatchErrorContinuationOption):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_1"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch Error Continuation Option: Stop (and the default)", "Stop",
		"One message with Create, Get of an object that does not exist, and Create; then Get "+
			"Attributes of the first key and Locate (the Name of the second, which must find nothing)",
		batchStop(kmipkit.BatchErrorContinuationOptionStop))

	// [messages/batch-error-continuation-option-continue]
	// With Continue, the request after the one that failed is done too: both keys exist.
	// KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_1"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch Error Continuation Option: Continue", "a failure in the middle",
		"One message (Continue) with Create, Get of an object that does not exist, and Create; "+
			"then Get Attributes of both keys",
		batchContinue)

	// [messages/batch-error-continuation-option-undo]
	// With Undo, what was done before the failure is undone: the Create is not a Success, and
	// nobody finds a key with its name.
	// KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchErrorContinuationOption type="Enumeration" value="Undo"/>
	//       <BatchCount type="Integer" value="2"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <Name>
	//             <NameValue type="TextString" value="$NAME_0"/>
	//             <NameType type="Enumeration" value="UninterpretedTextString"/>
	//           </Name>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Batch Error Continuation Option: Undo", "a failure after a Create",
		"One message (Undo) with Create and Get of an object that does not exist; then Locate "+
			"(the Name of the key)",
		batchUndo)
}

// clientCorrelationValue: the server logs it, which nobody sees from here;
// what is tried is that it is no obstacle.
func clientCorrelationValue(s *session) bool {
	client := s.connection()
	if client == nil {
		return false
	}
	answer := &kmipkit.QueryResponse{}
	err := client.SendWith(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}, answer,
		&kmipkit.CallOptions{ClientCorrelationValue: "kmipkit-interop"})
	return s.settle("Query", err) && s.ensure(len(answer.Operations) > 0, "the answer has no operations")
}

// ---- The size of the answer ------------------------------------------------------

func maximumResponseSize(s *session) bool {
	client := s.connection()
	if client == nil {
		return false
	}
	request := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	err := client.SendWith(ctx, request, nil,
		&kmipkit.CallOptions{HeaderFields: &kmipkit.HeaderFields{MaximumResponseSize: 64}})
	if err == nil {
		return s.failWrong("the server answered with more bytes than the Maximum Response Size of the request")
	}
	if failure(err).ResultReason == kmipkit.ResultReasonResponseTooLarge {
		return true
	}
	if failure(err).ConnectionFailure {
		s.reconnect()
	}
	return s.failStep("Query", err)
}

// messageExtension sends a Message Extension of a vendor that no server knows.
// If it is critical the server has to reject the whole message; if it is not,
// KMIP says that it may go on as if it were not there, and does not oblige it
// (2.1, 9.13).
func messageExtension(critical bool) checkBody {
	return func(s *session) bool {
		client := s.connection()
		if client == nil {
			return false
		}
		extension := kmipkit.MessageExtension{
			VendorIdentification: "kmipkit.interop",
			CriticalityIndicator: critical,
			VendorExtension:      []*kmipkit.Item{kmipkit.Text(0x54F001, "kmipkit-interop")},
		}
		request := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
		err := client.SendWith(ctx, request, nil,
			&kmipkit.CallOptions{MessageExtensions: []kmipkit.MessageExtension{extension}})
		if err == nil {
			if critical {
				return s.failWrong("the server did what was asked, and did not refuse a critical extension " +
					"that it does not know")
			}
			s.note("the server passed over the extension")
			return true
		}
		if failure(err).Kind == kmipkit.StatusServer {
			reason := "no Result Reason"
			if failure(err).ResultReason != 0 {
				reason = enumName(kmipkit.TagResultReason, uint32(failure(err).ResultReason))
			}
			s.note("the server refused the message: %s", reason)
			return true
		}
		if failure(err).ConnectionFailure {
			s.reconnect()
		}
		return s.failStep("Query", err)
	}
}

// ---- The Asynchronous Indicator --------------------------------------------------

func asynchronousCreate(indicator kmipkit.AsynchronousIndicator) checkBody {
	return func(s *session) bool {
		client := s.connection()
		if client == nil {
			return false
		}
		name := s.newName()
		request := batchCreate(256, name, cipherUsage)
		// Whatever goes wrong here is the answer to the Create, which the
		// check looks at itself: it does not go through s.send.
		created := &kmipkit.CreateResponse{}
		answer := client.SendWith(ctx, request, created, &kmipkit.CallOptions{Asynchronous: indicator})
		if answer != nil && failure(answer).ConnectionFailure {
			s.reconnect()
		}
		if answer == nil {
			s.track(created.UniqueIdentifier.Text)
		}
		s.note("the server's answer: %s", describeAnswer(answer))
		if answer == nil {
			if indicator == kmipkit.AsynchronousIndicatorMandatory {
				return s.failWrong("the server performed the request synchronously, with no " +
					"Asynchronous Correlation Value")
			}
			return true
		}
		if failure(answer).Kind == kmipkit.StatusPending {
			if indicator == kmipkit.AsynchronousIndicatorProhibited {
				s.failWrong("the server answered Operation Pending to a request that prohibits it")
			}
			// The key must not be left behind; the first failure counts.
			_, ok := s.finish(name, failure(answer).CorrelationValue)
			return ok && indicator != kmipkit.AsynchronousIndicatorProhibited
		}
		return s.failStep("Create", answer)
	}
}

func messageAsynchronous(s *session) {
	indicators := []struct {
		row       string
		indicator kmipkit.AsynchronousIndicator
	}{
		{"Asynchronous Indicator: Prohibited", kmipkit.AsynchronousIndicatorProhibited},
		{"Asynchronous Indicator: Optional", kmipkit.AsynchronousIndicatorOptional},
		{"Asynchronous Indicator: Mandatory", kmipkit.AsynchronousIndicatorMandatory},
	}
	for _, each := range indicators {
		// [messages/asynchronous-indicator]
		// Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
		// either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
		// gives the answer of the Create.
		// It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator: Optional
		// | Asynchronous Indicator: Mandatory.
		// KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
		// It sends, in KMIP 2.1, for Asynchronous Indicator: Prohibited (in the others change
		// AsynchronousIndicator):
		//   <RequestMessage>
		//     <RequestHeader>
		//       <ProtocolVersion>
		//         <ProtocolVersionMajor type="Integer" value="2"/>
		//         <ProtocolVersionMinor type="Integer" value="1"/>
		//       </ProtocolVersion>
		//       <AsynchronousIndicator type="Enumeration" value="Prohibited"/>
		//       <BatchCount type="Integer" value="1"/>
		//     </RequestHeader>
		//     <BatchItem>
		//       <Operation type="Enumeration" value="Create"/>
		//       <RequestPayload>
		//         <ObjectType type="Enumeration" value="SymmetricKey"/>
		//         <Attributes>
		//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//           <CryptographicLength type="Integer" value="256"/>
		//           <Name>
		//             <NameValue type="TextString" value="$NAME_0"/>
		//             <NameType type="Enumeration" value="UninterpretedTextString"/>
		//           </Name>
		//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//         </Attributes>
		//       </RequestPayload>
		//     </BatchItem>
		//   </RequestMessage>
		s.check(areaMessage, each.row, "on a Create",
			"Create (AES-256) with the Asynchronous Indicator in the header; if the answer is "+
				"Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name)",
			asynchronousCreate(each.indicator))
	}
}

func checksMessages(s *session) {
	messageBatches(s)
	messageAsynchronous(s)
	// [messages/maximum-response-size]
	// An answer that does not fit in 64 bytes is refused with Response Too Large, and is not sent.
	// KMIP: Maximum Response Size (9.12 in 2.0 and 2.1, 9.10 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <MaximumResponseSize type="Integer" value="64"/>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryOperations"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Maximum Response Size", "on a Query",
		"Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "+
			"it must be refused with Response Too Large",
		maximumResponseSize)
	// [messages/client-correlation-value]
	// A request with a Client Correlation Value, which the server may write in its log, is answered
	// as one without it.
	// KMIP: Correlation Value (Client) (9.9 in 2.0 and 2.1, 9.7 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <ClientCorrelationValue type="TextString" value="kmipkit-interop"/>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryOperations"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Client Correlation Value", "on a Query",
		"Query (Query Operations) with a Client Correlation Value", clientCorrelationValue)
	// [messages/message-extension]
	// An extension that no server knows: if it is critical the message has to be refused; if it is
	// not, the Query is answered, and the report says what the server did.
	// It makes 2 checks: not critical | critical.
	// KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
	// It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryOperations"/>
	//       </RequestPayload>
	//       <MessageExtension>
	//         <VendorIdentification type="TextString" value="kmipkit.interop"/>
	//         <CriticalityIndicator type="Boolean" value="false"/>
	//         <VendorExtension>
	//           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
	//         </VendorExtension>
	//       </MessageExtension>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Message Extension", "not critical",
		"Query (Query Operations) with a Message Extension of an unknown vendor, which is not "+
			"critical: the server may pass over it",
		messageExtension(false))
	// [messages/message-extension]
	// An extension that no server knows: if it is critical the message has to be refused; if it is
	// not, the Query is answered, and the report says what the server did.
	// It makes 2 checks: not critical | critical.
	// KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
	// It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryOperations"/>
	//       </RequestPayload>
	//       <MessageExtension>
	//         <VendorIdentification type="TextString" value="kmipkit.interop"/>
	//         <CriticalityIndicator type="Boolean" value="false"/>
	//         <VendorExtension>
	//           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
	//         </VendorExtension>
	//       </MessageExtension>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaMessage, "Message Extension", "critical",
		"Query (Query Operations) with a Message Extension of an unknown vendor, which is "+
			"critical: the server must refuse the message",
		messageExtension(true))
}
