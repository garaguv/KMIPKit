#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Find out why something does not work: see the messages, check a request before sending it, read where an error
/// comes from and what it suggests, and turn the library's logs on.</summary>
/// <remarks>
/// <code>
/// dotnet run --project bindings/csharp/examples -- Diagnostics
/// KMIPKIT_LOG=debug ...         the logs, without changing the program
/// KMIP_LOG_TO_CSHARP=1 ...      the logs, to a function of the program
/// </code>
/// <para>Common.cs says which variables name the server.</para>
/// </remarks>
internal static class Diagnostics
{
    internal static int Run()
    {
        // 5. The library's logs: off unless asked for. KMIPKIT_LOG turns them on without changing the program; here the
        //    program does, and gets each line. What a program sets wins over the environment.
        if (Common.Variable("KMIP_LOG_TO_CSHARP") is not null)
        {
            Kmip.EnableLogging(LogLevel.Info, (level, target, message) =>
                Console.Error.WriteLine($"{level} {target}: {message}"));
        }
        try
        {
            using var client = Client.Connect(Common.Options().WithTrace(Trace));
            Example(client);
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    /// <summary>1. A trace: every message, as it is exchanged. The text has no secrets in it (keys, data and passwords are
    /// shown as their size), so it can go to a log. The function is called by the thread that uses the client.</summary>
    private static void Trace(Event ev) => Console.Error.WriteLine(ev.Text + "\n");

    private static void Example(Client client)
    {
        // The request form: the request as an object, every field by its name in the specification, the attributes one by
        // one. It is what the shortcuts (client.CreateAesKey(256, KeyPurpose.Encrypt) builds this same request) build and send; a program writes
        // it itself to keep a request, check or preview it before sending it, put it in a batch later, or give a field no
        // shortcut has (docs/csharp/requests.md).
        CreateRequest create = new CreateRequest()
            .WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(new Attributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                .AddInteger(Tag.CryptographicLength, 256)
                .AddName(Common.UniqueName("diagnostics"))
                .AddUsage(CryptographicUsageMask.Encrypt));

        // 2. A request can be seen and checked before it is sent. The preview is the message as it would travel; validating
        //    says whether it can be written in the KMIP version of the connection.
        Console.WriteLine($"--- what would be sent ---\n{client.PreviewRequest(create)}");
        client.ValidateRequest(create);
        Id key = client.Create(create).UniqueIdentifier!;
        try
        {
            // Something this version of KMIP does not have is found without the server: before KMIP 3.0 an object cannot be
            // fetched by its name.
            try
            {
                client.ValidateRequest(new GetRequest().WithUniqueIdentifier(Id.Name("backups")));
            }
            catch (KmipException refusal)
            {
                Console.WriteLine($"--- not valid in KMIP {client.Version.Label()} ---\n{refusal.Message}\n");
            }

            // 3. An error says where it comes from and what happened; its hint, when there is one, what to try; its detail,
            //    what is technical. The trace has printed the message and the hint already. The first question: did the
            //    server answer, or was there nothing to act on?
            try
            {
                client.Get("there is no such object").Send();
            }
            catch (KmipServerException refusal)
            {
                Console.WriteLine($"--- an error ---\n{refusal.Message}");
                if (refusal.Hint is not null)
                {
                    Console.WriteLine($"hint: {refusal.Hint}");
                }
                // Errors are data, too: a program can tell them apart.
                Console.WriteLine($"the server refused; kind: {refusal.Kind}, result reason: "
                    + Common.NameOf(Tag.ResultReason, refusal.ResultReason));
            }
            catch (KmipLibraryException failure)
            {
                Console.WriteLine($"--- an error ---\n{failure.Message}");
                if (failure.Detail is not null)
                {
                    Console.WriteLine($"detail: {failure.Detail}");
                }
                Console.WriteLine($"the library's error; kind: {failure.Kind}");
            }

            // 4. A response keeps the message it was read from, exactly as it arrived, for when even the trace is not enough.
            GetResponse got = client.Get(key).Send();
            Console.WriteLine($"\n--- the raw response: {got.RawTtlv?.Length ?? 0} bytes of TTLV ---");
        }
        finally
        {
            Common.Remove(client, key);
        }
    }
}
