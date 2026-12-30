#nullable enable

using System;
using System.Collections.Generic;
using System.Text;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What a message can ask for beyond one operation: batches, the ID
/// Placeholder, what to do when a request of a batch fails, and the
/// Asynchronous Indicator.
/// </summary>
public static class Messages
{
    private const Area TableArea = Area.Message;
    private const string NoSuchObject = "kmipkit-interop-no-such-object";

    public static void Run(Session s)
    {
        Batches(s);
        Asynchronous(s);
        // [messages/maximum-response-size]
        // An answer that does not fit in 64 bytes is refused with Response Too Large, and is not
        // sent.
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
        s.Check(TableArea, "Maximum Response Size", "on a Query",
            "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "
                + "it must be refused with Response Too Large",
            MaximumResponseSize);
        // [messages/client-correlation-value]
        // A request with a Client Correlation Value, which the server may write in its log, is
        // answered as one without it.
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
        s.Check(TableArea, "Client Correlation Value", "on a Query",
            "Query (Query Operations) with a Client Correlation Value", ClientCorrelationValue);
        // [messages/message-extension]
        // An extension that no server knows: if it is critical the message has to be refused; if it
        // is not, the Query is answered, and the report says what the server did.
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
        s.Check(TableArea, "Message Extension", "not critical",
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is not "
                + "critical: the server may pass over it",
            x => MessageExtension(x, false));
        // [messages/message-extension]
        // An extension that no server knows: if it is critical the message has to be refused; if it
        // is not, the Query is answered, and the report says what the server did.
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
        s.Check(TableArea, "Message Extension", "critical",
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is "
                + "critical: the server must refuse the message",
            x => MessageExtension(x, true));
    }

    /// <summary>
    /// A Message Extension of a vendor that no server knows. If it is critical the server has to
    /// reject the whole message; if it is not, KMIP says that it may go on as if it were not
    /// there, and does not oblige it (2.1, 9.13).
    /// </summary>
    private static void MessageExtension(Session s, bool critical)
    {
        var extension = new Types.MessageExtension
        {
            VendorIdentification = "kmipkit.interop",
            CriticalityIndicator = critical,
            VendorExtension = [Item.Text(0x54F001, "kmipkit-interop")],
        };
        QueryRequest request = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        try
        {
            s.Client().Send(request, new Call().WithMessageExtension(extension));
        }
        catch (KmipServerException e)
        {
            string reason = e.ResultReason == 0
                ? "no Result Reason" : Kit.EnumName(Tag.ResultReason, e.ResultReason);
            s.Note($"the server refused the message: {reason}");
            return;
        }
        catch (KmipException e)
        {
            if (e.IsConnectionFailure)
            {
                s.Reconnect();
            }
            throw FailAnswer("Query", new Answer(null, e));
        }
        Session.Ensure(!critical,
            "the server did what was asked, and did not refuse a critical extension that it does not know");
        s.Note("the server passed over the extension");
    }

    /// <summary>The server logs it, which nobody sees from here: what is tried is that it is no obstacle.</summary>
    private static void ClientCorrelationValue(Session s)
    {
        QueryResponse answer = Envelopes.Step(s, "Query", c => c.Send(
            new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]),
            new Call().WithClientCorrelationValue("kmipkit-interop")));
        Session.Ensure(answer.Operations is { Count: > 0 }, "the answer has no operations");
    }

    // ---- The answer to one request of a batch

    private sealed record Answer(Response? Response, KmipException? Error)
    {
        public bool Answered => Error is null;
        public bool Refused => Error is not null && Error.Kind == ErrorKind.Server;
        public T As<T>() where T : Response => (T)Response!;
    }

    private static Answer AnswerOf<T>(BatchResults results, Receipt<T> receipt) where T : Response
    {
        try
        {
            return new Answer(results.Get(receipt), null);
        }
        catch (KmipException e)
        {
            return new Answer(null, e);
        }
    }

    private static Fail FailAnswer(string step, Answer a) => Session.FailFrom(step, a.Error!);

    private static string Describe(Answer a)
    {
        if (a.Answered)
        {
            return "Success";
        }
        KmipException e = a.Error!;
        switch (e.Kind)
        {
            case ErrorKind.Server:
                var line = new StringBuilder(Kit.EnumName(Tag.ResultStatus, e.ResultStatus));
                if (e.ResultReason != 0)
                {
                    line.Append(", ").Append(Kit.EnumName(Tag.ResultReason, e.ResultReason));
                }
                if (e.ResultMessage is not null)
                {
                    line.Append(": ").Append(e.ResultMessage);
                }
                return line.ToString();
            case ErrorKind.NotPerformed:
                return "no answer (not performed)";
            case ErrorKind.Pending:
                return "Operation Pending";
            default:
                return string.IsNullOrEmpty(e.Message) ? "no details" : e.Message;
        }
    }

    // ---- Building and sending a batch

    private static Receipt<T> Add<T>(Batch batch, Request<T> request) where T : Response
    {
        try
        {
            return batch.Add(request);
        }
        catch (KmipException e)
        {
            throw Session.FailFrom("Batch", e);
        }
    }

    private static CreateRequest Create(int bits, string name, uint usage)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, bits)
            .AddName(name)
            .AddMask(Tag.CryptographicUsageMask, usage);
        return new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes);
    }

    private static void OnError(Batch batch, uint option)
    {
        try
        {
            batch.WithOnError(option);
        }
        catch (KmipException e)
        {
            throw Session.FailFrom("Batch", e);
        }
    }

    private static BatchResults Send(Session s, string step, Batch batch)
    {
        try
        {
            return batch.Send();
        }
        catch (KmipException e)
        {
            if (e.IsConnectionFailure)
            {
                s.Reconnect();
            }
            throw Session.FailFrom(step, e);
        }
    }

    /// <summary>
    /// Whether the object exists, by asking for its attributes. Only a server that
    /// says that it does not have it tells that it does not: another failure says
    /// nothing of the object, and is that of the check.
    /// </summary>
    private static bool Exists(Session s, string id)
    {
        try
        {
            Kit.GetAttributes(s, id);
            return true;
        }
        catch (Fail)
        {
            // Try tolerant read below.
        }
        try
        {
            Kit.AllAttributes(s, id);
            return true;
        }
        catch (Fail f) when (Kit.IsGone(f))
        {
            return false;
        }
    }

    // ---- Batches

    private static void SeveralOperations(Session s)
    {
        string firstName = s.Name();
        string secondName = s.Name();
        using Batch batch = s.Client().Batch();
        Receipt<CreateResponse> firstReceipt = Add(batch, Create(256, firstName, Kit.CipherUsage));
        Receipt<CreateResponse> secondReceipt = Add(batch, Create(128, secondName, Kit.CipherUsage));
        Receipt<QueryResponse> queryReceipt =
            Add(batch, new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]));
        BatchResults results = Send(s, "Batch", batch);
        int count = results.Count;
        Session.Ensure(count == 3, () => $"{count} answers for 3 requests");
        Answer first = AnswerOf(results, firstReceipt);
        Answer second = AnswerOf(results, secondReceipt);
        foreach (Answer created in new[] { first, second })
        {
            if (created.Answered)
            {
                s.Track(created.As<CreateResponse>().UniqueIdentifier);
            }
        }
        if (!first.Answered)
        {
            throw FailAnswer("Create (1st)", first);
        }
        if (!second.Answered)
        {
            throw FailAnswer("Create (2nd)", second);
        }
        Answer queried = AnswerOf(results, queryReceipt);
        if (!queried.Answered)
        {
            throw FailAnswer("Query", queried);
        }
        string firstId = Kit.TextOf(first.As<CreateResponse>().UniqueIdentifier)!;
        string secondId = Kit.TextOf(second.As<CreateResponse>().UniqueIdentifier)!;
        IReadOnlyList<uint>? operations = queried.As<QueryResponse>().Operations;
        Session.Ensure(operations is not null && operations.Count > 0, "Query returned no operations");
        byte[] key = Kit.GetBytes(s, firstId);
        Session.Ensure(key.Length == 32, () => $"the first key has {key.Length} bytes");
        byte[] other = Kit.GetBytes(s, secondId);
        Session.Ensure(other.Length == 16, () => $"the second key has {other.Length} bytes");
    }

    private static string? ResponseAsJson(BatchResults results)
    {
        byte[]? json = results.RawJson;
        if (json is not null && json.Length > 0)
        {
            return System.Text.Encoding.UTF8.GetString(json);
        }
        bool xml = results.RawXml is { Length: > 0 };
        byte[]? raw = xml ? results.RawXml : results.RawTtlv;
        if (raw is null || raw.Length == 0)
        {
            return null;
        }
        try
        {
            return System.Text.Encoding.UTF8.GetString(Item.Decode(xml ? Encoding.Xml : Encoding.Ttlv, raw).Encode(Encoding.Json));
        }
        catch (KmipException)
        {
            return null;
        }
    }

    private static void IdPlaceholder(Session s, bool omitted)
    {
        if (omitted && s.Version == KmipVersion.V3_0)
        {
            throw new Fail(Outcome.NotInVersion("KMIP 3.0 requires the Unique Identifier"));
        }
        string name = s.Name();
        using Batch batch = s.Client().Batch();
        Id? placeholder = omitted ? null : Id.Placeholder(UniqueIdentifier.IdPlaceholder);
        Receipt<CreateResponse> createdReceipt = Add(batch, Create(256, name, Kit.CipherUsage));
        Receipt<ActivateResponse> activatedReceipt = Add(batch, new ActivateRequest().WithUniqueIdentifier(placeholder));
        Receipt<GetResponse> gotReceipt = Add(batch, new GetRequest().WithUniqueIdentifier(placeholder));
        BatchResults results = Send(s, "Batch", batch);
        Answer created = AnswerOf(results, createdReceipt);
        if (!created.Answered)
        {
            throw FailAnswer("Create", created);
        }
        string id = Kit.TextOf(created.As<CreateResponse>().UniqueIdentifier)!;
        s.Track(id);

        Answer activated = AnswerOf(results, activatedReceipt);
        if (!activated.Answered)
        {
            string? message = ResponseAsJson(results);
            if (message is not null)
            {
                s.Note($"the response message: `{message}`");
            }
            throw FailAnswer("Activate", activated);
        }

        Answer got = AnswerOf(results, gotReceipt);
        if (!got.Answered)
        {
            throw FailAnswer("Get", got);
        }
        GetResponse key = got.As<GetResponse>();
        string returned = key.UniqueIdentifier?.Text ?? string.Empty;
        Session.Ensure(returned == id, () => $"Get returned {returned} after creating {id}");
        byte[]? bytes = Kit.KeyBytes(s, key.Object);
        Session.Ensure(bytes is not null && bytes.Length == 32, () => $"Get returned {Kit.Describe(key.Object)}");
        Kit.ExpectState(s, id, State.Active);
    }

    /// <summary>
    /// The three requests of the checks of the Batch Error Continuation
    /// Option: Create, Get of an object that does not exist, and Create with
    /// the Name <paramref name="LastName"/>.
    /// </summary>
    private sealed record WithAFailure(Answer First, Answer Failed, Answer Last, string LastName)
    {
        public string FirstId => Kit.TextOf(First.As<CreateResponse>().UniqueIdentifier)!;
        public string LastId => Kit.TextOf(Last.As<CreateResponse>().UniqueIdentifier)!;
    }

    private static WithAFailure SendWithAFailure(Session s, uint option)
    {
        string firstName = s.Name();
        string secondName = s.Name();
        using Batch batch = s.Client().Batch();
        if (option != 0)
        {
            OnError(batch, option);
        }
        Receipt<CreateResponse> firstReceipt = Add(batch, Create(256, firstName, Kit.CipherUsage));
        Receipt<GetResponse> missingReceipt = Add(batch, new GetRequest().WithUniqueIdentifier(NoSuchObject));
        Receipt<CreateResponse> lastReceipt = Add(batch, Create(256, secondName, Kit.CipherUsage));
        BatchResults results = Send(s, "Batch", batch);
        return new WithAFailure(AnswerOf(results, firstReceipt), AnswerOf(results, missingReceipt),
            AnswerOf(results, lastReceipt), secondName);
    }

    private static void Stop(Session s, uint option)
    {
        WithAFailure sent = SendWithAFailure(s, option);
        if (!sent.First.Answered)
        {
            throw FailAnswer("Create (1st)", sent.First);
        }
        s.Track(sent.FirstId);
        if (sent.Last.Answered)
        {
            s.Track(sent.LastId);
        }
        Session.Ensure(sent.Failed.Refused,
            () => $"Get of an object that does not exist: {Describe(sent.Failed)}");
        s.Note("the request after the failure: " + Describe(sent.Last));
        Session.Ensure(sent.Last.Refused || sent.Last.Error?.Kind == ErrorKind.NotPerformed,
            "the server did not stop at the request that failed");
        IReadOnlyList<Id> found = Operations.Locate(s, new KmipAttributes().AddName(sent.LastName));
        Kit.TrackNamed(s, found, sent.LastName);
        Session.Ensure(found.Count == 0, "the server performed the request after the one that failed");
        Session.Ensure(Exists(s, sent.FirstId), "the object created before the failure does not exist");
    }

    private static void ContinueAfterAFailure(Session s)
    {
        WithAFailure sent = SendWithAFailure(s, BatchErrorContinuationOption.Continue);
        if (sent.First.Answered)
        {
            s.Track(sent.FirstId);
        }
        if (sent.Last.Answered)
        {
            s.Track(sent.LastId);
        }
        Session.Ensure(sent.Failed.Refused,
            () => $"Get of an object that does not exist: {Describe(sent.Failed)}");
        if (!sent.First.Answered)
        {
            throw FailAnswer("Create (1st)", sent.First);
        }
        if (!sent.Last.Answered)
        {
            throw FailAnswer("Create (after the failure)", sent.Last);
        }
        Session.Ensure(sent.FirstId != sent.LastId, "both Create answer with the same Unique Identifier");
        foreach (string id in new[] { sent.FirstId, sent.LastId })
        {
            Session.Ensure(Exists(s, id), () => $"{id} was created and does not exist");
        }
    }

    private static void Undo(Session s)
    {
        string name = s.Name();
        Answer created;
        Answer failed;
        using (Batch batch = s.Client().Batch())
        {
            OnError(batch, BatchErrorContinuationOption.Undo);
            Receipt<CreateResponse> createdReceipt = Add(batch, Create(256, name, Kit.CipherUsage));
            Receipt<GetResponse> missingReceipt = Add(batch, new GetRequest().WithUniqueIdentifier(NoSuchObject));
            BatchResults results = Send(s, "Batch", batch);
            created = AnswerOf(results, createdReceipt);
            failed = AnswerOf(results, missingReceipt);
        }
        if (created.Answered)
        {
            s.Track(created.As<CreateResponse>().UniqueIdentifier);
        }
        s.Note("the Create that was undone: " + Describe(created));
        Session.Ensure(failed.Refused, () => $"Get of an object that does not exist: {Describe(failed)}");
        bool undone = created.Refused && created.Error!.ResultStatus == ResultStatus.OperationUndone;
        Session.Ensure(undone, () => $"the Create before the failure is answered with {Describe(created)}");
        LocateResponse found = s.Go("Locate", new LocateRequest().WithAttributes(new KmipAttributes().AddName(name)));
        Session.Ensure(found.UniqueIdentifiers is null || found.UniqueIdentifiers.Count == 0,
            "the object of the undone Create still exists");
    }

    private static void Batches(Session s)
    {
        // [messages/batch-several-operations-in-one-message]
        // Three requests in one message have three answers, in their order: two keys, of 32 and of
        // 16 bytes, and the operations that the server has.
        // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0
        // and 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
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
        s.Check(TableArea, "Batch: several operations in one message", "Create, Create and Query",
            "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); "
                + "then Get of each key",
            SeveralOperations);

        // [messages/id-placeholder]
        // The requests after a Create, in the same message, are about the key it made though they
        // do not have its identifier: the Get gives that key, and it is Active at the end.
        // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
        // leaving the Unique Identifier out.
        // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0,
        // 11.58 in 2.1, 11.60 in 3.0).
        // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID
        // Placeholder (in the others change UniqueIdentifier):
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
        s.Check(TableArea, "Batch: ID Placeholder", "written as the Unique Identifier Enumeration value ID Placeholder",
            "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes "
                + "(State)",
            x => IdPlaceholder(x, false));
        // [messages/id-placeholder]
        // The requests after a Create, in the same message, are about the key it made though they
        // do not have its identifier: the Get gives that key, and it is Active at the end.
        // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
        // leaving the Unique Identifier out.
        // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0,
        // 11.58 in 2.1, 11.60 in 3.0).
        // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID
        // Placeholder (in the others change UniqueIdentifier):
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
        s.Check(TableArea, "Batch: ID Placeholder", "by leaving the Unique Identifier out",
            "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes "
                + "(State)",
            x => IdPlaceholder(x, true));

        const string stopped = "One message with Create, Get of an object that does not exist, and Create; then Get "
            + "Attributes of the first key and Locate (the Name of the second, which must find nothing)";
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
        s.Check(TableArea, "Batch Error Continuation Option: Stop (and the default)", "no Batch Error Continuation Option",
            stopped, x => Stop(x, 0));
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
        s.Check(TableArea, "Batch Error Continuation Option: Stop (and the default)", "Stop",
            stopped, x => Stop(x, BatchErrorContinuationOption.Stop));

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
        s.Check(TableArea, "Batch Error Continuation Option: Continue", "a failure in the middle",
            "One message (Continue) with Create, Get of an object that does not exist, and Create; then Get "
                + "Attributes of both keys",
            ContinueAfterAFailure);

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
        s.Check(TableArea, "Batch Error Continuation Option: Undo", "a failure after a Create",
            "One message (Undo) with Create and Get of an object that does not exist; then Locate "
                + "(the Name of the key)",
            Undo);
    }

    // ---- The size of the answer

    private static void MaximumResponseSize(Session s)
    {
        QueryRequest request = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        try
        {
            s.Client().Send(request, new Call().WithHeaderFields(new HeaderFields { MaximumResponseSize = 64 }));
        }
        catch (KmipServerException e) when (e.ResultReason == ResultReason.ResponseTooLarge)
        {
            return;
        }
        catch (KmipException e)
        {
            if (e.IsConnectionFailure)
            {
                s.Reconnect();
            }
            throw FailAnswer("Query", new Answer(null, e));
        }
        throw Fail.Wrong("the server answered with more bytes than the Maximum Response Size of the request");
    }

    // ---- The Asynchronous Indicator

    private static void AsynchronousCreate(Session s, uint indicator)
    {
        string name = s.Name();
        CreateRequest request = Create(256, name, Kit.CipherUsage);
        Answer answer;
        try
        {
            answer = new Answer(s.Client().Send(request, new Call().WithAsynchronous(indicator)), null);
        }
        catch (KmipException e)
        {
            if (e.IsConnectionFailure)
            {
                s.Reconnect();
            }
            answer = new Answer(null, e);
        }
        if (answer.Answered)
        {
            s.Track(answer.As<CreateResponse>().UniqueIdentifier);
        }
        s.Note("the server's answer: " + Describe(answer));
        if (answer.Answered)
        {
            if (indicator == AsynchronousIndicator.Mandatory)
            {
                throw Fail.Wrong(
                    "the server performed the request synchronously, with no Asynchronous Correlation Value");
            }
            return;
        }
        if (answer.Error!.Kind == ErrorKind.Pending)
        {
            // The key must not be left behind.
            Fail? failure = null;
            try
            {
                Versions.Finish(s, new Versions.Pending(name, answer.Error.CorrelationValue));
            }
            catch (Fail f)
            {
                failure = f;
            }
            if (indicator == AsynchronousIndicator.Prohibited)
            {
                throw Fail.Wrong("the server answered Operation Pending to a request that prohibits it");
            }
            if (failure is not null)
            {
                throw failure;
            }
            return;
        }
        throw FailAnswer("Create", answer);
    }

    private static void Asynchronous(Session s)
    {
        (string Row, uint Indicator)[] indicators = [
            ("Asynchronous Indicator: Prohibited", AsynchronousIndicator.Prohibited),
            ("Asynchronous Indicator: Optional", AsynchronousIndicator.Optional),
            ("Asynchronous Indicator: Mandatory", AsynchronousIndicator.Mandatory),
        ];
        foreach (var (row, indicator) in indicators)
        {
            uint ind = indicator;
            // [messages/asynchronous-indicator]
            // Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
            // either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
            // gives the answer of the Create.
            // It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator:
            // Optional | Asynchronous Indicator: Mandatory.
            // KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
            // 3.0).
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
            s.Check(TableArea, row, "on a Create",
                "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, "
                    + "Poll, whose answer must be that of the Create, and Locate (the Name)",
                x => AsynchronousCreate(x, ind));
        }
    }
}
