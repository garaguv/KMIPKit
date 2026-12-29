#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Send several requests in one message: a batch.</summary>
/// <remarks>
/// <para>The server performs the requests of a batch in order and answers them all in one message. A request may leave out
/// the object it acts on: the server then uses the object of the request before it (the <em>ID Placeholder</em>), so a key
/// can be created and read, or created and activated, without a round trip in between. Common.cs says which variables name
/// the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- BatchExample</code>
/// </remarks>
internal static class BatchExample
{
    internal static int Run() => Common.Run(Example);

    /// <summary>What happened to one request of a batch, in a few words.</summary>
    private static string Outcome<TResponse>(BatchResults results, Receipt<TResponse> receipt)
        where TResponse : Response
    {
        try
        {
            results.Get(receipt);
            return "done";
        }
        catch (KmipException error)
        {
            return $"refused ({error.Message})";
        }
    }

    private static void Example(Client client)
    {
        // 1. Two requests, one message. A shortcut of the client builds the request of the first; the batch gives a receipt
        //    for each. The second names no object: it acts on the one the first made.
        using Batch batch = client.Batch();
        Receipt<CreateResponse> created = batch.Add(client.CreateAesKey(256)
            .WithName(Common.UniqueName("batch"))
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Request);
        Receipt<GetResponse> fetched = batch.Add(new GetRequest().WithUniqueIdentifier(Id.Placeholder()));
        BatchResults results = batch.Send();

        // A receipt remembers the operation, so each answer has its own type.
        Id? key = results.Get(created).UniqueIdentifier!;
        try
        {
            byte[] material = client.KeyBytes(results.Get(fetched).Object!);
            Console.WriteLine($"one message created {key} and returned its {material.Length} bytes");
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(material);
            Destroy(client, key);
            key = null;
        }
        finally
        {
            // The key was made, whatever came after.
            Common.Remove(client, key);
        }
    }

    private static void Destroy(Client client, Id key)
    {
        // 2. Each request has its own outcome. Send fails only if the message could not be exchanged; a request the server
        //    refuses is an error of that request alone. By default the server stops at the first failure; Continue asks it to
        //    go on.
        using Batch batch = client.Batch().WithOnError(BatchErrorContinuationOption.Continue);
        Receipt<DestroyResponse> destroyed = batch.Add(new DestroyRequest().WithUniqueIdentifier(key));
        Receipt<GetResponse> fetchedAgain = batch.Add(new GetRequest().WithUniqueIdentifier(key));
        BatchResults results = batch.Send();

        Console.WriteLine($"destroy: {Outcome(results, destroyed)}");
        Console.WriteLine($"get after destroy: {Outcome(results, fetchedAgain)}");
        // The key must be gone whatever the second request said: Get throws the error of the request if it had one.
        results.Get(destroyed);
    }
}
