#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Use the server with <c>await</c>, without a thread that waits while a request is in flight.</summary>
/// <remarks>
/// <para>The asynchronous pool takes the same options and the same requests as the client of the other examples, and its
/// methods give a <see cref="Task"/>. The pool has a thread of its own that sends the requests over its connections.
/// Common.cs says which variables name the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- AsyncPoolExample</code>
/// </remarks>
internal static class AsyncPoolExample
{
    private const int Tasks = 8;
    private const int Connections = 3;
    private const int Messages = 10;

    internal static async Task<int> RunAsync()
    {
        try
        {
            await ExampleAsync();
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    /// <summary>A task: its messages to encrypt, one after the other.</summary>
    private static async Task WorkAsync(AsyncPool pool, Id key, int number)
    {
        CryptographicParameters parameters = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithRandomIv(true) // the server makes the IV
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes);
        for (int message = 0; message < Messages; message++)
        {
            byte[] data = System.Text.Encoding.UTF8.GetBytes($"message {message} of task {number}");
            await pool.Encrypt(key, data).WithParameters(parameters).Send();
        }
    }

    private static async Task ExampleAsync()
    {
        // The options are the ones of the synchronous client: what they say about retries, connections per request, the trace
        // or the encoding means the same. The first connection is opened now, to agree with the server on the version of
        // KMIP; OpenAsync does it without blocking.
        ClientOptions options = Common.Options().WithRetry(Retry.Of(3, TimeSpan.FromMilliseconds(100)));
        await using var pool = await AsyncPool.OpenAsync(options, Connections);

        // The methods of the pool are those of the client, with a Task for each answer.
        CreateResponse created = await pool.CreateAesKey(256)
            .WithName(Common.UniqueName("async"))
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send();
        Id key = created.UniqueIdentifier!;
        try
        {
            await pool.Activate(key).Send();

            // The tasks: all of them are in flight at once, over the connections of the pool, and no thread waits meanwhile.
            // WhenAll ends once all have ended, so none uses the key when it goes, and throws the first failure.
            long started = Stopwatch.GetTimestamp();
            await Task.WhenAll(Enumerable.Range(0, Tasks).Select(number => WorkAsync(pool, key, number)));
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{Tasks * Messages} messages encrypted by {Tasks} tasks over {pool.Idle} connections in {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F3} ms"));
        }
        finally
        {
            // Remove the key, whatever happened and whatever state it is in.
            await pool.Retire(key, Common.RevocationReason()).Send();
        }
        // Disposing of the pool waits for everything in flight, then stops its thread.
    }
}
