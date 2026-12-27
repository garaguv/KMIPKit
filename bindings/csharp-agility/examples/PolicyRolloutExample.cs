#nullable enable

using System;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Roll out a stricter policy without breaking a running program: first in warn mode, where every request still goes
/// out and what the policy would refuse is reported; then enforced; then replaced while the program runs, as a refresh
/// from outside would. The server is named as for every example (Common.cs).
/// </summary>
internal static class PolicyRolloutExample
{
    /// <summary>The stricter policy: symmetric keys of 256 bits only.</summary>
    private const string Strict = """
        format: 1
        name: strict
        rules:
          - rule: aes-256
            operations: [Create]
            object_types: [Symmetric Key]
            field: Cryptographic Length
            allow: {at_least: 256}
            reason: 128-bit keys are being retired

        """;

    /// <summary>What it is replaced with: 128 bits allowed again, and reported.</summary>
    private const string Relaxed = """
        format: 1
        name: relaxed
        rules:
          - rule: aes-128-reported
            operations: [Create]
            field: Cryptographic Length
            warn: 128

        """;

    // [report]
    /// <summary>What the policy found: on the thread that sends the request.</summary>
    private static void Report(Finding finding)
    {
        string what = finding.Kind switch
        {
            FindingKind.Refused => "refused",
            FindingKind.Warned => "warned",
            FindingKind.Filled => "filled in",
            _ => "found",
        };
        string applied = finding.Enforced ? string.Empty : " (would be, once enforced)";
        Console.WriteLine($"policy {finding.Policy}, rule {finding.Rule}: {what}{applied}: {finding.Message}");
    }
    // [/report]

    /// <summary>An AES key of 128 bits: what the stricter policy retires.</summary>
    private static Id ShortKey(Client client) =>
        client.Send(Common.SymmetricKey(CryptographicAlgorithm.Aes, 128)).UniqueIdentifier!;

    private static int Example(Client client, Guard guard)
    {
        // [rollout]
        // 1. Warn mode: the key is made, and the finding says what would be
        //    refused.
        guard.OnFinding(Report);
        Id first = ShortKey(client);
        Console.WriteLine($"warn mode: made {first}");
        Common.Retire(client, first);

        // 2. Enforced: the same request is refused, and nothing is sent.
        guard.Mode = Mode.Enforce;
        try
        {
            Id made = ShortKey(client);
            Console.Error.WriteLine("the enforced policy did not refuse a 128-bit key");
            Common.Retire(client, made);
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine($"enforced: refused: {refused.Message}");
        }

        // 3. A new policy, put in force while the program runs: the requests
        //    sent from now on follow it.
        using (Policy relaxed = Policy.FromYaml(Relaxed))
        {
            guard.SetPolicy(relaxed);
        }
        Id last = ShortKey(client);
        Console.WriteLine($"policy relaxed: made {last}");
        Common.Retire(client, last);
        return 0;
        // [/rollout]
    }

    internal static int Run(string[] args)
    {
        using Policy strict = Policy.FromYaml(Strict);
        // Warn mode: nothing is refused yet, everything is reported.
        using var guard = new Guard(strict, Mode.Warn);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        return Example(client, guard);
    }
}
