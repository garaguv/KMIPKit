#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What the library does between the program and the server, against a real
/// one: pools, cancelling, batches, what is sent again, hooks, the log and the
/// errors (docs/decisions/0082, suite <c>client</c>). Nothing here is of KMIP: a
/// failure is of the library, or says what a program meets with this server.
///
/// The counterpart of verifications/runners/rust/src/checks/client.rs: the same checks,
/// in the same order, with the same rows, variants and texts.
/// </summary>
public static class ClientChecks
{
    /// <summary>What making a key, reading it and destroying it needs.</summary>
    private static readonly string[] Keys = ["Create", "Get", "Destroy"];

    /// <summary>An object no server has.</summary>
    private const string NoSuch = "kmipkit-no-such-object";

    private const string Password = "kmipkit-hunter2-hunter2";

    /// <summary>How long the server has to send something.</summary>
    private const int WaitSeconds = 30;

    /// <summary>How many threads, or calls at once.</summary>
    private static int Concurrency => (int)Options.Number("concurrency", 8);

    public static void Run(Session s)
    {
        // [client-pool/shared-by-threads]
        // More threads than connections take turns: each makes, reads and destroys its keys, and at
        // the end no connection is in use.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Pool, "Pool: shared by threads", "--concurrency threads over 2 connections, 3 keys each",
            "Create; Get; Destroy (each thread, 3 times)", Keys, SharedByThreads);
        // [client-pool/closed-with-a-client-lent]
        // A pool that is closed while a client of it is lent refuses to lend another, and that
        // client cannot send either.
        // No message here: nothing may be sent.
        s.Check(Area.Pool, "Pool: closed with a client lent", "a pool of 2 connections",
            "Discover Versions, which must not be sent", ClosedWithOneLent);
        // [client-async/many-calls-at-once]
        // Many calls at once over two connections: each has the answer to its own request.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Async, "Asynchronous pool: many calls at once", "--concurrency calls over 2 connections",
            "Create (all at once); Get (all at once); Destroy (all at once)", Keys, s1 => Wait(ManyAtOnce(s1)));
        // [client-async/one-client-kept-for-several-calls]
        // A client that is kept makes several calls in order, and its connection goes back to the
        // pool.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Async, "Asynchronous pool: one client kept for several calls",
            "a key made, read and destroyed", "Create; Get; Destroy", Keys, s1 => Wait(OneClientKept(s1)));
        // [client-cancel/the-pool-goes-on-after-it]
        // Of six requests at once, three are cancelled: the others have their answers, and the pool
        // still works.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DiscoverVersions"/>
        //   <RequestPayload/>
        s.Check(Area.Cancel, "Cancel: the pool goes on after it", "3 of 6 requests over 1 connection",
            "Discover Versions (6 at once, 3 of them cancelled); Discover Versions", s1 => Wait(AfterACancel(s1)));
        // [client-batches/each-request-has-its-answer]
        // Three requests in one message: the second one fails, and its error is that of the server,
        // while the first and the third have their keys.
        // KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation
        // Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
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
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="128"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.CheckIf(Area.Batches, "Batch: each request has its answer",
            "two keys of other lengths and, between them, an object that is not there",
            "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation Option: Continue); Get (each key)",
            Keys, EachHasItsAnswer);
        // [client-retry/a-connection-that-was-closed-is-opened]
        // The other end closes the connection between two requests. The library opens another by
        // itself, and the second is answered.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Retry, "Retry: a connection that was closed is opened again",
            "closed by the other end between two requests", "Create; Get, over a new connection", Keys, OpenedAgain);
        // [client-retry/a-get-whose-answer-was-lost-is-sent]
        // The answer to a Get is lost. The library sends it again, because reading twice changes
        // nothing.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Retry, "Retry: a Get whose answer was lost is sent again",
            "closed once the server has answered", "Create; Get (twice: the first answer is lost)", Keys, GetAgain);
        // [client-retry/a-create-that-may-have-arrived-is-not]
        // The connection is lost when a Create is sent. The library does not send it again, because
        // there could be two keys: the error says that it may have arrived.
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
        s.CheckIf(Area.Retry, "Retry: a Create that may have arrived is not sent again",
            "closed when it is sent, before the server has it", "Create; Create, which is lost; Get (the first key)",
            Keys, CreateOnce);
        // [client-hooks/refuses-a-request]
        // A function of the program refuses a Destroy: it is never sent, and the error has the
        // reason that the program gave.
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
        s.CheckIf(Area.Hooks, "Hook: refuses a request", "every Destroy",
            "Create; Destroy, which is refused here; Destroy", Keys, HookRefuses);
        // [client-hooks/fills-a-field]
        // A function of the program writes a Name in every Create that has none, and the key has
        // it.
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
        s.CheckIf(Area.Hooks, "Hook: fills a field", "a Name in every Create",
            "Create, without a Name; Get Attributes (Name)", ["Create", "Get Attributes", "Destroy"], HookFills);
        // [client-hooks/an-event-for-each-call]
        // The program is told of each of four calls, with its operation, and which one failed.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Hooks, "Telemetry: an event for each call", "4 calls, one of them refused",
            "Create; Get; Destroy; Get, which fails", Keys, AnEventForEachCall);
        // [client-hooks/no-secret-in-it]
        // With everything logged, a password that is registered and read is in no line.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SecretData"/>
        //     <Attributes>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SecretData>
        //       <SecretDataType type="Enumeration" value="Password"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(23 bytes)"/>
        //         </KeyValue>
        //       </KeyBlock>
        //     </SecretData>
        //   </RequestPayload>
        s.CheckIf(Area.Hooks, "Log: no secret in it", "a password registered and read, with everything logged",
            "Register (Secret Data); Get; Destroy", ["Register", "Get", "Destroy"], NoSecretInTheLog);
        // [client-errors/what-the-server-refuses]
        // The error of a Get of an object that is not there says that the server refused it, with
        // its status and its reason.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1,
        // 9.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
        //   </RequestPayload>
        s.CheckIf(Area.Errors, "Error: what the server refuses", "an object that is not there", "Get", ["Get"],
            ErrorOfTheServer);
        // [client-errors/what-was-closed]
        // A client, a pool or an envelope that the program closed refuses to do more, with an error
        // that says so, and closing it again is no error. Rust has none of this: what is closed
        // there cannot be named.
        // No message here: nothing may be sent.
        s.Check(Area.Errors, "Error: what was closed",
            "a client, a pool, an asynchronous pool and an envelope, closed twice", "nothing", WhatWasClosed);
        // [client-calls/what-is-shown-is-what-is-sent]
        // The library shows a Create as text without sending it, and the message that is sent then
        // is that one.
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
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
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.CheckIf(Area.Calls, "Call: what is shown is what is sent", "a Create", "Create; Destroy", Keys, ShownIsSent);
        // [client-calls/a-message-already-encoded]
        // The library sends the bytes of a message that the program wrote, and reads the answer.
        // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="DiscoverVersions"/>
        //       <RequestPayload/>
        //     </BatchItem>
        //   </RequestMessage>
        s.Check(Area.Calls, "Call: a message already encoded", "written by the program in TTLV", "Discover Versions",
            AlreadyEncoded);
        // [client-calls/the-answer-as-the-server-wrote-it]
        // The library gives the payload of an answer as the items that the server wrote, without
        // reading them.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //   </RequestPayload>
        s.CheckIf(Area.Calls, "Call: the answer as the server wrote it", "the payload of a Get Attributes",
            "Create; Get Attributes (State), which the answer has to have", ["Create", "Get Attributes", "Destroy"], s1 =>
            {
                string id = Kit.CreateAes(s1, 256, Kit.CipherUsage);
                Item payload = s1.GoRaw("Get Attributes", new GetAttributesRequest().WithUniqueIdentifier(id)
                    .WithAttributeReferences([Kit.MakeReference(Tag.State)]));
                Session.Ensure(payload.Child(Tag.UniqueIdentifier) is not null,
                    "the payload has no Unique Identifier");
                Session.Ensure(payload.Child(Tag.Attributes)?.Child(Tag.State) is not null,
                    "the payload has no State");
            });
        // [client-calls/an-object-retired]
        // One call takes an Active key out of use and destroys it, with the operations that the
        // version of KMIP has for it.
        // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
        // Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Destroy"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Calls, "Call: an object retired", "an Active key",
            "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy",
            ["Create", "Activate", "Get Attributes", "Destroy"], Retired);
        // [client-listener/a-notify-or-a-put-of-the-server]
        // A server that is set to do it tells the program, at --listen, that a key changed. Without
        // that option the check is not run.
        // KMIP: Notify (6.2.2); Put (6.2.3).
        // No message here: the message of this check is the one of the server.
        s.CheckIf(Area.Listener, "Listener: a Notify or a Put of the server",
            "at --listen, 30 seconds after a key changes",
            "Create; Activate; Revoke; Destroy, and the server sends Notify or Put",
            ["--listen", "--cert", "--key", "--ca"], WhatTheServerTells);
        // [client-profile/the-one-that-fits]
        // The library says which of its profiles is of this server, by the name and the version
        // that the server gives. One it has no profile for is not run.
        // No message here: the message is a Query of the Server Information.
        s.Check(Area.Profile, "Profile: the one that fits", "by what the server says it is",
            "Query (Query Server Information)", s1 => ProfileOf(s1));
        // [client-profile/a-key-with-it]
        // With that profile, a key is made, read and destroyed.
        // No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
        // Create, a Get and a Destroy.
        s.CheckIf(Area.Profile, "Profile: a key with it", "a key made, read and destroyed",
            "Query (Query Server Information); Create; Get; Destroy", Keys, AKeyWithTheProfile);
    }

    /// <summary>A step that is not on the client of the session: a failure is of <paramref name="step"/>.</summary>
    internal static T Named<T>(string step, Func<T> call)
    {
        try
        {
            return call();
        }
        catch (KmipException e)
        {
            throw Session.FailFrom(step, e);
        }
    }

    // ---- Pools

    /// <summary>The common case pool_shared_by_threads.</summary>
    private static void SharedByThreads(Session s)
    {
        using Pool pool = Named("connect", () => Pool.Open(s.ConnectOptions(), 2));
        // Destroyed by its thread, and by the check if that failed.
        var made = new ConcurrentQueue<Id>();
        var failed = new ConcurrentQueue<Exception>();
        Thread[] threads = Enumerable.Range(0, Concurrency).Select(_ => new Thread(() =>
        {
            try
            {
                for (int index = 0; index < 3; index++)
                {
                    using Client client = pool.Acquire();
                    Id id = client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send().UniqueIdentifier!;
                    made.Enqueue(id);
                    // The client compares: an answer of another thread is an error.
                    client.Get(id).Send();
                    client.Destroy(id).Send();
                }
            }
            catch (Exception e)
            {
                failed.Enqueue(e);
            }
        })).ToArray();
        Array.ForEach(threads, thread => thread.Start());
        Array.ForEach(threads, thread => thread.Join());
        foreach (Id id in made)
        {
            s.Track(id);
        }
        if (failed.TryDequeue(out Exception? first))
        {
            throw first is KmipException e
                ? Session.FailFrom("a thread of the pool", e) : Fail.Wrong($"a thread of the pool: {first.Message}");
        }
        AllOther(made, Concurrency * 3);
        Session.Ensure(pool.InUse == 0 && pool.Idle <= 2,
            () => $"{pool.InUse} connections in use and {pool.Idle} idle");
    }

    /// <summary>The common case pool_closed_with_a_client_lent.</summary>
    private static void ClosedWithOneLent(Session s)
    {
        Pool pool = Named("connect", () => Pool.Open(s.ConnectOptions(), 2));
        using Client client = Named("connect", pool.Acquire);
        pool.Dispose();
        Closed("a request of the client that was lent", "the pool", () => client.Send(new DiscoverVersionsRequest()));
        Closed("asking the pool for another", "the pool", () => pool.Acquire());
    }

    private static void Closed(string what, string of, Action call)
    {
        try
        {
            call();
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        catch (KmipException e)
        {
            throw Fail.Wrong($"{what} says \"{e.Message}\", and not that {of} is closed");
        }
        throw Fail.Wrong($"{what} works with {of} closed");
    }

    private static void AllOther(IEnumerable<Id> ids, int expected)
    {
        int other = ids.Select(id => id.ToString()).Distinct().Count();
        Session.Ensure(other == expected, () => $"{other} other keys, not {expected}");
    }

    // ---- The asynchronous pool

    private static void Wait(Task work) => work.GetAwaiter().GetResult();

    private static Task<AsyncPool> OpenAsync(Session s, int size) =>
        Settled("connect", AsyncPool.OpenAsync(s.ConnectOptions(), size));

    private static async Task<T> Settled<T>(string step, Task<T> answer)
    {
        try
        {
            return await answer;
        }
        catch (KmipException e)
        {
            throw Session.FailFrom(step, e);
        }
    }

    /// <summary>Starts every call at once, and waits for all.</summary>
    private static Task<T[]> All<T>(string step, IEnumerable<Task<T>> calls) =>
        Settled(step, Task.WhenAll(calls.ToArray()));

    /// <summary>
    /// Waits for the pool to have nothing in use: a connection that was abandoned is closed by a
    /// thread of its own.
    /// </summary>
    private static async Task AtRest(AsyncPool pool)
    {
        for (int turn = 0; turn < 3000; turn++)
        {
            if (pool.InUse == 0)
            {
                return;
            }
            await Task.Delay(10);
        }
        throw Fail.Wrong($"{pool.InUse} connections in use, 30 seconds later");
    }

    /// <summary>The common case async_pool_with_many_at_once.</summary>
    private static async Task ManyAtOnce(Session s)
    {
        await using AsyncPool pool = await OpenAsync(s, 2);
        var made = new ConcurrentQueue<Id>();
        async Task<Id> Create()
        {
            Id id = (await pool.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send()).UniqueIdentifier!;
            made.Enqueue(id);
            return id;
        }
        Id[] ids;
        try
        {
            ids = await All("Create", Enumerable.Range(0, Concurrency).Select(_ => Create()));
        }
        finally
        {
            // Every one that was made, before the first failure ends it.
            foreach (Id id in made)
            {
                s.Track(id);
            }
        }
        GetResponse[] found = await All("Get", ids.Select(id => pool.Get(id).Send()));
        Session.Ensure(found.Select(got => got.UniqueIdentifier?.ToString()).SequenceEqual(ids.Select(id => id.ToString())),
            "a Get has the key that another asked for");
        await All("Destroy", ids.Select(id => pool.Destroy(id).Send()));
        await AtRest(pool);
        Session.Ensure(pool.Idle <= 2, () => $"{pool.Idle} idle connections");
        AllOther(ids, Concurrency);
    }

    private static async Task OneClientKept(Session s)
    {
        await using AsyncPool pool = await OpenAsync(s, 2);
        await using (AsyncClient client = await Settled("connect", pool.AcquireAsync()))
        {
            Id id = (await Settled("Create", client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send())).UniqueIdentifier!;
            s.Track(id);
            await Settled("Get", client.Get(id).Send());
            Session.Ensure((pool.InUse, pool.Idle) == (1, 0),
                () => $"{pool.InUse} connections in use and {pool.Idle} idle");
            await Settled("Destroy", client.Destroy(id).Send());
        }
        await AtRest(pool);
    }

    /// <summary>The common case async_pool_after_a_cancel. It only reads: what is cancelled may have been done.</summary>
    private static async Task AfterACancel(Session s)
    {
        await using AsyncPool pool = await OpenAsync(s, 1);
        using var cancel = new CancellationTokenSource();
        Task<DiscoverVersionsResponse>[] asked = Enumerable.Range(0, 6).Select(index =>
            pool.SendAsync(new DiscoverVersionsRequest(), index % 2 == 0 ? cancel.Token : default)).ToArray();
        cancel.Cancel();
        for (int index = 0; index < asked.Length; index++)
        {
            try
            {
                // One that was cancelled may have ended before.
                await Settled("Discover Versions", asked[index]);
            }
            catch (OperationCanceledException e)
            {
                Session.Ensure(index % 2 == 0, () => $"a request that nobody cancelled ended so: {e.Message}");
            }
        }
        await Settled("Discover Versions after the cancelled ones", pool.SendAsync(new DiscoverVersionsRequest()));
        await AtRest(pool);
    }

    // ---- Batches

    /// <summary>The common case batch_each_request_has_its_answer.</summary>
    private static void EachHasItsAnswer(Session s)
    {
        Client client = s.Client();
        using Batch batch = client.Batch().WithOnError(BatchErrorContinuationOption.Continue);
        Receipt<CreateResponse> first = batch.Add(client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Request);
        Receipt<GetResponse> none = batch.Add(new GetRequest().WithUniqueIdentifier(NoSuch));
        Receipt<CreateResponse> last = batch.Add(client.CreateAesKey(128, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Request);
        BatchResults results = Envelopes.Step(s, "send the batch", _ => batch.Send());
        // Every one that was made, before the first failure ends it.
        var made = new[] { first, last }.Select(receipt =>
        {
            try
            {
                Id id = results.Get(receipt).UniqueIdentifier!;
                s.Track(id);
                return (Id: id, Failed: (KmipException?)null);
            }
            catch (KmipException e)
            {
                return (Id: null!, Failed: e);
            }
        }).ToList();
        try
        {
            results.Get(none);
            throw Fail.Wrong("a Get of what is not there has an object");
        }
        catch (KmipException e)
        {
            if (e.Kind != ErrorKind.Server)
            {
                throw Session.FailFrom("the Get between them", e);
            }
        }
        foreach (((Id id, KmipException? failed), int bits) in made.Zip([256, 128]))
        {
            if (failed is not null)
            {
                throw Session.FailFrom("Create in the batch", failed);
            }
            int length = Kit.GetBytes(s, Kit.TextOf(id)!).Length * 8;
            Session.Ensure(length == bits, () => $"the key of {bits} bits has {length}");
        }
    }

    // ---- Connections that are lost

    /// <summary>Runs <paramref name="body"/> with a client through a relay, and a key made with it.</summary>
    private static void Through(Session s, Action<Relay, string> body)
    {
        // A connection for each request has none to lose between two.
        if (Options.Option("connection") == "per-request")
        {
            throw Fail.NotRun("needs --connection persistent");
        }
        using Relay relay = NewRelay(s);
        s.SetReach(Reach.Run with { Address = "127.0.0.1", Port = relay.Port });
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Kit.Get(s, id);
        if (relay.Connections != 1)
        {
            throw Fail.NotRun("the server closes the connection after each answer");
        }
        body(relay, id);
    }

    private static Relay NewRelay(Session s)
    {
        try
        {
            return new Relay(Options.Option("host")!, s.Config.Transport.Port());
        }
        catch (SocketException e)
        {
            throw Fail.Wrong($"the relay of this program: {e.Message}");
        }
    }

    private static void Connections(Relay relay, int expected)
    {
        int had = relay.Connections;
        Session.Ensure(had == expected, () => $"the client opened {had} connections, not {expected}");
    }

    private static void OpenedAgain(Session s) => Through(s, (relay, id) =>
    {
        relay.CloseAll();
        Kit.Get(s, id);
        Connections(relay, 2);
    });

    private static void GetAgain(Session s) => Through(s, (relay, id) =>
    {
        relay.Do(Relay.Next.CutAnswer);
        Kit.Get(s, id);
        Connections(relay, 2);
    });

    private static void CreateOnce(Session s) => Through(s, (relay, id) =>
    {
        relay.Do(Relay.Next.CutRequest);
        // Not through the session, which would open another connection.
        try
        {
            s.Track(s.Client().CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send().UniqueIdentifier);
            throw Fail.Wrong("the Create was sent again");
        }
        catch (KmipException e)
        {
            Session.Ensure(e.IsConnectionFailure,
                () => $"it is not told as a connection that was lost: {e.Message}");
            Session.Ensure(!e.NothingWasSent, "the error says that nothing was sent");
        }
        Connections(relay, 1);
        // The client is as good as before.
        Kit.Get(s, id);
        Connections(relay, 2);
    });

    // ---- Hooks, events and the log

    private static List<uint?> OperationsOf(Item message) =>
        message.ChildrenWith(Tag.BatchItem).Select(item => item.Child(Tag.Operation)?.EnumerationValue).ToList();

    /// <summary>The common case hook_refuses.</summary>
    private static void HookRefuses(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Client client = s.Client();
        client.SetRequestHook(message => OperationsOf(message).Contains(Operation.Destroy)
            ? Verdict.Refuse("not on a friday") : Verdict.Send());
        try
        {
            client.Destroy(id).Send();
            throw Fail.Wrong("the Destroy was sent");
        }
        catch (KmipException e)
        {
            Session.Ensure(e.Kind == ErrorKind.Refused && e.Message.Contains("not on a friday", StringComparison.Ordinal),
                () => $"the error is not of the hook: {e.Message}");
            Session.Ensure(e.NothingWasSent, "the error does not say that nothing was sent");
        }
        finally
        {
            client.SetRequestHook(null);
        }
        s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(id));
    }

    private static void HookFills(Session s)
    {
        string name = s.Name();
        Item given = s.Version == KmipVersion.V3_0 ? Item.Text(Tag.Name, name) : Kit.MakeName(name);
        Client client = s.Client();
        client.SetRequestHook(message => OperationsOf(message).SequenceEqual([Operation.Create])
            ? Verdict.Fill(WithAttribute(message, given)) : Verdict.Send());
        Id id;
        try
        {
            id = Envelopes.Step(s, "Create",
                c => c.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send().UniqueIdentifier!);
        }
        finally
        {
            client.SetRequestHook(null);
        }
        s.Track(id);
        Item? has = Kit.GetAttribute(s, Kit.TextOf(id)!, Tag.Name);
        Session.Ensure(has is not null && Kit.NameText(has) == name,
            () => $"the key has the name {Kit.ItemLine(has)}, and not the one of the hook");
    }

    /// <summary>A copy of a Create with an attribute more.</summary>
    private static Item WithAttribute(Item item, Item given) => item.Tag switch
    {
        Tag.Attributes => Item.Structure(item.Tag, [.. item.Children, given]),
        Tag.RequestMessage or Tag.BatchItem or Tag.RequestPayload =>
            Item.Structure(item.Tag, item.Children.Select(child => WithAttribute(child, given)).ToList()),
        _ => item,
    };

    /// <summary>
    /// Runs <paramref name="body"/> with a client and its events of a kind, but those of the
    /// connection itself, which are not of the program.
    /// </summary>
    private static void Traced(Session s, EventKind kind, Action<Client, ConcurrentQueue<Event>> body)
    {
        var events = new ConcurrentQueue<Event>();
        using Client client = Named("connect", () => Client.Connect(s.ConnectOptions().WithTrace(seen =>
        {
            if (seen.Kind == kind)
            {
                events.Enqueue(seen);
            }
        })));
        events.Clear();
        body(client, events);
    }

    private static void AnEventForEachCall(Session s) => Traced(s, EventKind.Call, (client, events) =>
    {
        Id id = Named("Create", () => client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send()).UniqueIdentifier!;
        s.Track(id);
        Named("Get", () => client.Get(id).Send());
        Named("Destroy", () => client.Destroy(id).Send());
        try
        {
            client.Get(NoSuch).Send();
            throw Fail.Wrong("a Get of what is not there works");
        }
        catch (KmipException)
        {
            // As it has to be.
        }
        string seen = string.Join(", ", events.Select(one => $"{one.Operation} {(one.ErrorKind is null ? "well" : "failed")}"));
        Session.Ensure(seen == "Create well, Get well, Destroy well, Get failed", () => $"the events are {seen}");
    });

    private static void NoSecretInTheLog(Session s)
    {
        if (Kmip.LoggingLevel != LogLevel.Off)
        {
            throw Fail.NotRun("the log of this run goes where KMIPKIT_LOG says");
        }
        var lines = new ConcurrentQueue<string>();
        Kmip.EnableLogging(LogLevel.Trace, (_, _, line) => lines.Enqueue(line));
        try
        {
            RegisterAPassword(s);
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Session.Ensure(!lines.IsEmpty, "the library logged nothing");
        string[] secrets = [Password, Convert.ToHexString(Kit.Text(Password)),
            Convert.ToBase64String(Kit.Text(Password)).TrimEnd('=')];
        // Not which: the report must not show it either.
        Session.Ensure(!lines.Any(line => secrets.Any(secret => line.Contains(secret, StringComparison.OrdinalIgnoreCase))),
            "a line of the log has the password");
    }

    /// <summary>Registers a password, reads it and destroys it.</summary>
    private static void RegisterAPassword(Session s)
    {
        string id = Kit.Register(s, Objects.PasswordObject(KeyFormatType.Raw, Kit.Text(Password)),
            new KmipAttributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey));
        Session.Ensure(Kit.BytesOf(s, id, ObjectType.SecretData).AsSpan().SequenceEqual(Kit.Text(Password)),
            "the password read is not the one registered");
        s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(id));
    }

    // ---- Errors

    /// <summary>The common case error_of_the_server.</summary>
    private static void ErrorOfTheServer(Session s)
    {
        try
        {
            s.Client().Get(NoSuch).Send();
        }
        catch (KmipException e)
        {
            s.Keep(e);
            Session.Ensure(!e.NothingWasSent, "the error says that nothing was sent");
            if (e.Kind != ErrorKind.Server)
            {
                throw Session.FailFrom("Get", e);
            }
            Session.Ensure(e.ResultStatus == ResultStatus.OperationFailed,
                () => $"the Result Status is {Kit.EnumName(Tag.ResultStatus, e.ResultStatus)}");
            Session.Ensure(e.ResultReason != 0, "the error has no Result Reason");
            // KMIP lets a server leave it out.
            if (string.IsNullOrEmpty(e.ResultMessage))
            {
                s.Note("the server gives no Result Message");
            }
            return;
        }
        throw Fail.Wrong("a Get of what is not there works");
    }

    private static void WhatWasClosed(Session s)
    {
        Client client = Named("connect", () => Client.Connect(s.ConnectOptions()));
        Pool pool = Named("connect", () => Pool.Open(s.ConnectOptions(), 1));
        AsyncPool other = Named("connect", () => AsyncPool.Open(s.ConnectOptions(), 1));
        var envelope = new Envelope("a-key");
        foreach (IDisposable one in new IDisposable[] { client, pool, envelope })
        {
            one.Dispose();
            one.Dispose();
        }
        Wait(other.DisposeAsync().AsTask());
        Wait(other.DisposeAsync().AsTask());
        Closed("a request of the client", "it", () => client.Send(new DiscoverVersionsRequest()));
        Closed("asking the pool for a client", "it", () => pool.Acquire());
        Closed("a request of the asynchronous pool", "it", () => Wait(other.SendAsync(new DiscoverVersionsRequest())));
        Closed("sealing with the envelope", "it", () => envelope.Seal(s.Client(), [], []));
    }

    // ---- Calls written by the program

    private static void ShownIsSent(Session s) => Traced(s, EventKind.Request, (client, events) =>
    {
        CreateCall<CreateResponse> call = client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage);
        Named("validate the request", () =>
        {
            call.Validate();
            return true;
        });
        string shown = Named("show the request", call.Preview);
        Session.Ensure(events.IsEmpty, "showing it sent it");
        s.Track(Named("Create", call.Send).UniqueIdentifier);
        List<string?> sent = events.Select(one => one.Message).ToList();
        Session.Ensure(sent.SequenceEqual([shown]),
            () => $"what was shown is not what was sent: {shown} / {string.Join(" / ", sent)}");
    });

    private static void AlreadyEncoded(Session s)
    {
        string[] version = s.Version.Label().Split('.');
        Item header = Item.Structure(Tag.RequestHeader,
            Item.Structure(Tag.ProtocolVersion,
                Item.Integer(Tag.ProtocolVersionMajor, int.Parse(version[0], CultureInfo.InvariantCulture)),
                Item.Integer(Tag.ProtocolVersionMinor, int.Parse(version[1], CultureInfo.InvariantCulture))));
        // KMIP 3.0 has no Batch Count.
        if (Kmip.TagInVersion(Tag.BatchCount, s.Version))
        {
            header = header.With(Item.Integer(Tag.BatchCount, 1));
        }
        Item message = Item.Structure(Tag.RequestMessage,
            header,
            Item.Structure(Tag.BatchItem,
                Item.Enumeration(Tag.Operation, Operation.DiscoverVersions),
                Item.Structure(Tag.RequestPayload)));
        byte[] answer = Envelopes.Step(s, "send the message", c => c.Exchange(message.Encode(Encoding.Ttlv)));
        List<Item> items = Item.Decode(Encoding.Ttlv, answer).ChildrenWith(Tag.BatchItem).ToList();
        Session.Ensure(items.Count == 1 && Kit.ChildEnumeration(items[0], Tag.ResultStatus) == ResultStatus.Success,
            () => $"the answer is not one Success: {Kit.ItemsLine(items)}");
    }

    private static void Retired(Session s)
    {
        string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        Item reason = Item.Structure(Tag.RevocationReason,
            Item.Enumeration(Tag.RevocationReasonCode, RevocationReasonCode.CessationOfOperation));
        Envelopes.Step(s, "retire the key", c => c.Retire(id, reason).Send());
        uint state;
        try
        {
            state = Kit.GetState(s, id);
        }
        catch (Fail failed) when (Kit.IsGone(failed))
        {
            // Gone; others know it only as destroyed.
            return;
        }
        Session.Ensure(state is State.Destroyed or State.DestroyedCompromised,
            () => $"the key that was retired is {Kit.EnumName(Tag.State, state)}");
    }

    // ---- What the server sends

    private static void WhatTheServerTells(Session s)
    {
        ListenerOptions options = new ListenerOptions(Options.Option("listen")!)
            .WithCertificateFile(Options.Option("cert")).WithKeyFile(Options.Option("key"))
            .WithCaFile(Options.Option("ca")).WithAcceptTimeout(TimeSpan.FromSeconds(1))
            // A server may keep its connection open after what it said.
            .WithTimeout(TimeSpan.FromSeconds(5));
        Listener listener;
        try
        {
            listener = Listener.Bind(options);
        }
        catch (KmipException e)
        {
            throw Fail.Wrong($"the listener of this program: {e.Message}");
        }
        using (listener)
        {
            string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
            try
            {
                Kit.Revoke(s, id, RevocationReasonCode.CessationOfOperation);
            }
            catch (Fail)
            {
                // It is destroyed all the same.
            }
            s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(id));
            DateTime until = DateTime.UtcNow.AddSeconds(WaitSeconds);
            var told = new List<string>();
            Handler handler = new Handler().OnPut(put => told.Add($"Put of {put.UniqueIdentifier}"))
                .OnNotify(notify => told.Add($"Notify of {notify.UniqueIdentifier}"));
            string? last = null;
            while (told.Count == 0 && DateTime.UtcNow < until)
            {
                KmipKit.Connection connection;
                try
                {
                    connection = listener.Accept();
                }
                catch (KmipException e)
                {
                    last = e.Kind == ErrorKind.Timeout ? last : $"the last connection failed: {e.Message}";
                    continue;
                }
                using (connection)
                {
                    try
                    {
                        connection.Serve(handler);
                    }
                    catch (KmipException e)
                    {
                        last = $"the last connection ended so: {e.Message}";
                    }
                }
            }
            told.ForEach(s.Note);
            if (told.Count > 0)
            {
                return;
            }
            // KMIP does not say when a server tells: one that was silent did nothing wrong.
            // One that came and could not be served did.
            string nothing = $"the server sent nothing in {WaitSeconds} seconds";
            throw last is null ? Fail.NotRun(nothing) : Fail.Wrong($"{nothing}; {last}");
        }
    }

    // ---- The profile of the server

    /// <summary>The profile there is for this server, or why the check is not run.</summary>
    private static Profile ProfileOf(Session s)
    {
        DetectedProfile detected = Envelopes.Step(s, "Query", c => c.DetectProfile());
        s.Note(detected.Text);
        return detected.Profile ?? throw Fail.NotRun(detected.Product is null
            ? "KMIPKit has no profile of its own for this server"
            : "KMIPKit has no profile for that version of this server");
    }

    private static void AKeyWithTheProfile(Session s)
    {
        Profile profile = ProfileOf(s);
        using Client client = Named("connect with the profile",
            () => Client.Connect(s.ConnectOptions().WithProfile(profile)));
        Id id = Named("Create", () => client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(Kit.CipherUsage).Send()).UniqueIdentifier!;
        s.Track(id);
        Named("Get", () => client.Get(id).Send());
        Named("Destroy", () => client.Destroy(id).Send());
    }
}
