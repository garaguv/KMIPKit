#nullable enable

using System;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// One guard for an asynchronous pool: the hook is in the options of the pool, so every request goes through the same
/// policy on whatever connection it leaves, and a key is made by recipe without blocking the thread that asks. The policy
/// is docs/agility/samples/payments.yaml.
/// </summary>
internal static class PolicyAsyncExample
{
    // [create]
    /// <summary>
    /// Asks the pool for the key the recipe says, which the guard writes: the request CreateKey sends on a client, here
    /// without blocking. Returns the identifier of the key.
    /// </summary>
    private static async Task<Id> CreateKeyAsync(AsyncPool pool, Guard guard, string recipe, string name)
    {
        if (guard.KeyRequest(recipe, name, pool.Version) is not KeyRequest.Key key)
        {
            throw new ArgumentException($"{recipe} is the recipe of a pair", nameof(recipe));
        }
        CreateResponse created = await pool.SendAsync(key.Create);
        return created.UniqueIdentifier!;
    }
    // [/create]

    internal static async Task<int> RunAsync()
    {
        // [pool]
        // Every connection the pool opens asks this guard.
        using Policy policy = Policy.FromFile("docs/agility/samples/payments.yaml");
        using var guard = new Guard(policy, Mode.Enforce);
        await using AsyncPool pool = await AsyncPool.OpenAsync(Common.Options().WithRequestHook(guard.Hook), 2);
        // [/pool]
        return await Example(pool, guard);
    }

    private static async Task<int> Example(AsyncPool pool, Guard guard)
    {
        // [async]
        Id key = await CreateKeyAsync(pool, guard, "payments-dek", Common.UniqueName("async-dek"));
        Console.WriteLine($"made {key} as the recipe payments-dek says");
        try
        {
            // Another request, on any connection of the pool: the same policy
            // refuses a DES key, and nothing is sent.
            CreateResponse made = await pool.CreateSymmetricKey(CryptographicAlgorithm.Des, 64, KeyPurpose.Encrypt).Send();
            Console.Error.WriteLine($"the policy did not refuse {made.UniqueIdentifier}");
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine($"refused: {refused.Message}");
            return 0;
        }
        finally
        {
            await pool.Retire(key, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        }
        // [/async]
    }
}
