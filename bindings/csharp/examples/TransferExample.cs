#nullable enable

using System;
using System.IO;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Move a key of one KMIP server to another, wrapped on the way: first a rehearsal, which changes nothing, and then the
/// transfer, with its report and the table of old and new identifiers.
/// </summary>
/// <remarks>
/// The source is the server of every example. <c>KMIP_TARGET_HOST</c>, <c>KMIP_TARGET_PORT</c>, <c>KMIP_TARGET_CA</c>,
/// <c>KMIP_TARGET_CERT</c> and <c>KMIP_TARGET_KEY</c> name the target; what is not set is as in the source.
/// <c>KMIP_WRAPPING_KEY</c> and <c>KMIP_TARGET_WRAPPING_KEY</c> are the same AES key, by its identifier in each server:
/// docs/transfer.md says how to put it in both. From 1.3.0 on.
/// </remarks>
internal static class TransferExample
{
    internal static int Run()
    {
        if (Common.Variable("KMIP_WRAPPING_KEY") is not { } inSource
            || Common.Variable("KMIP_TARGET_WRAPPING_KEY") is not { } inTarget)
        {
            Console.Error.WriteLine(
                "KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have");
            return 1;
        }
        return Common.Run(source =>
        {
            using Client target = Client.Connect(Target());
            // A key to move; yours are there already.
            Id? key = source.CreateAesKey(256).WithName($"kmipkit-example-transfer-{Environment.ProcessId}")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt).Send().UniqueIdentifier;
            try
            {
                // WithEverything in place of WithOnly moves every object the client can see.
                Example(source, target,
                    new TransferOptions().WithWrappingKey(inSource, inTarget).WithOnly([key!.Text!]));
            }
            finally
            {
                Common.Remove(source, key);
            }
        });
    }

    private static void Example(Client source, Client target, TransferOptions options)
    {
        string journal = $"kmipkit-example-{Environment.ProcessId}.journal";

        TransferReport rehearsal = Transfer.Run(source, target, "old-kms", journal, options.WithDryRun());
        Console.WriteLine(rehearsal.Text);

        TransferReport report = Transfer.Run(source, target, "old-kms", journal, options.WithDryRun(false));
        // report.Json has all of it, for a program.
        Console.WriteLine(report.Text);
        Console.Write(report.Csv);

        foreach (TransferredObject moved in report.Objects)
        {
            // Only what this run made: with no way, it was there already.
            if (moved.Way is not null && moved.TargetId is { } id)
            {
                Common.Remove(target, id);
            }
        }
        File.Delete(journal);
    }

    private static ClientOptions Target()
    {
        ClientOptions options = Common.StandardOptions();
        if (Common.Variable("KMIP_TARGET_HOST") is { } host)
        {
            options.WithHost(host);
        }
        if (Common.Variable("KMIP_TARGET_PORT") is { } port)
        {
            options.WithPort(Common.ParsePort(port));
        }
        if (Common.Variable("KMIP_TARGET_CA") is { } ca)
        {
            options.WithCaFile(ca);
        }
        if (Common.Variable("KMIP_TARGET_CERT") is { } certificate && Common.Variable("KMIP_TARGET_KEY") is { } key)
        {
            options.WithCertificateFile(certificate).WithKeyFile(key);
        }
        return options;
    }
}
