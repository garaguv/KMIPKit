#nullable enable

using System;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Use the server from several threads with a pool of connections.</summary>
/// <remarks>
/// <para>A client is one connection and serves one request at a time. A pool opens connections as they are needed, up to a
/// limit, and lends them to whichever thread asks. This is what a web service does: one pool for the process, a client per
/// request being handled. Common.cs says which variables name the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- PoolExample</code>
/// </remarks>
internal static class PoolExample
{
    private const int Threads = 8;
    private const int Connections = 3;
    private const int Messages = 10;

    internal static int Run()
    {
        try
        {
            Example();
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    private static void Work(Pool pool, Id key, int number)
    {
        CryptographicParameters parameters = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithRandomIv(true) // the server makes the IV
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes);
        for (int message = 0; message < Messages; message++)
        {
            // The pool takes a connection for one request and has it back at the end: Get is for several in a row.
            // Waits here if the three connections are in use.
            byte[] data = System.Text.Encoding.UTF8.GetBytes($"message {message} of worker {number}");
            pool.Send(new EncryptRequest { UniqueIdentifier = key, CryptographicParameters = parameters.ToItem(), Data = data });
        }
    }

    private static void Example()
    {
        // Nothing is opened yet: connections are made when first needed.
        //
        // How the program reaches the server is said here, once, in the options: retries, the pool, and
        // WithConnection(ConnectionMode.PerRequest) to open and close a connection for each request instead of keeping them
        // open.
        //
        // Every client of the pool opens a new connection by itself if its own is lost, and sends again a request that only
        // reads. The retry says how many times and how long to wait: here three, after 100, 200 and 400 ms.
        ClientOptions options = Common.Options().WithRetry(Retry.Of(3, TimeSpan.FromMilliseconds(100)));
        using var pool = Pool.Open(options, Connections);
        Id? key = null;
        try
        {
            using (var client = pool.Acquire())
            {
                key = Common.CreateAesKey(client, Common.UniqueName("pool"),
                    CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt);
                client.Activate(key).Send();
            }

            long started = Stopwatch.GetTimestamp();
            // The pool is the one thing of the library threads may share. Each of these takes a thread of its own: the calls
            // of a client wait for their answer. The first failure is thrown here, once the rest have ended.
            Id shared = key;
            Task.WhenAll(Enumerable.Range(0, Threads).Select(number => Task.Factory.StartNew(
                () => Work(pool, shared, number), default, TaskCreationOptions.LongRunning, TaskScheduler.Default)))
                .GetAwaiter().GetResult();
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{Threads * Messages} messages encrypted by {Threads} threads over {pool.Idle} connections in {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F3} ms"));
        }
        finally
        {
            // Remove the key, whatever happened.
            if (key is not null)
            {
                using var client = pool.Acquire();
                Common.Remove(client, key);
            }
        }
        // The clients a pool lent are closed with it.
    }
}
