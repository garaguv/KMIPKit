#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Agility.Tests.Connected;

namespace KmipKit.Agility.Tests;

/// <summary>Migration, re-encryption and two signatures.</summary>
public sealed class MigrationTest
{
    private static readonly byte[] Order = "order 1: 3 pens, and more than sixteen bytes"u8.ToArray();
    private static readonly byte[] Shelf = "shelf 7"u8.ToArray();

    internal static Item Gcm() => new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm).WithTagLength(16).WithRandomIv(true).ToItem();

    private static Policy Of(int length, string signature) => Policy.FromYaml($$"""
        format: 1
        name: payments
        serial: {{length}}
        recipes:
          dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: {{length}}
              Cryptographic Usage Mask: [Encrypt, Decrypt]
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: {{signature}}, Cryptographic Length: 256}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
          classic:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}

        """);

    internal static Connected On(int? port = null) => new(port ?? TestServer.Get().Pairs, Of(256, "Ed25519"));

    /// <summary>A key made before the policy changed, which it does then.</summary>
    internal static Id Old(Connected on, string recipe, string name)
    {
        on.Put(Of(128, "ECDSA"));
        Id id = on.Make(recipe, name);
        on.Put(Of(256, "Ed25519"));
        return id;
    }

    /// <summary>What the key of before encrypted, with the key migrated since.</summary>
    internal static Encrypted Kept(Connected on, string name)
    {
        Id old = Old(on, "dek", name);
        Encrypted kept = Encrypted.Of(on.Client.Send(new EncryptRequest
        {
            UniqueIdentifier = old,
            CryptographicParameters = Gcm(),
            Data = Order,
            AuthenticatedEncryptionAdditionalData = Shelf,
        }), Shelf, Gcm());
        Fails(AgilityStatus.NotAsRecipe, () => on.Guard.Reencrypt(on.Client, "dek", name, kept));
        Assert.NotNull(on.Guard.Migrate(on.Client, "dek", name));
        on.Sent.Clear();
        on.Items.Clear();
        return kept;
    }

    internal static void Reads(Connected on, Encrypted data) => Assert.Equal(Order, on.Client.Send(new DecryptRequest
    {
        UniqueIdentifier = data.UniqueIdentifier,
        CryptographicParameters = data.CryptographicParameters,
        Data = data.Data,
        IvCounterNonce = data.IvCounterNonce,
        AuthenticatedEncryptionTag = data.AuthenticatedEncryptionTag,
        AuthenticatedEncryptionAdditionalData = data.AuthenticatedEncryptionAdditionalData,
    }).Data);

    [Theory]
    [InlineData("dek")]
    [InlineData("signing")]
    public void AKeyIsReplacedAndFoundByItsName(string recipe)
    {
        using Connected on = On();
        string name = "csharp-migrated-" + recipe;
        Id old = Old(on, recipe, name);
        Rotated migrated = on.Guard.Migrate(on.Client, recipe, name)!;
        Assert.Empty(migrated.Problems);
        Assert.Equal(old, migrated.Replaced.UniqueIdentifier);
        Assert.Equal((State.Active, State.Active), (migrated.State, migrated.ReplacedState));
        Assert.Equal(recipe == "dek", migrated.Created.PublicKey is null);
        Assert.Equal(migrated.Created.UniqueIdentifier, on.Guard.Key(on.Client, name));
        Assert.Null(on.Guard.Migrate(on.Client, recipe, name));
        Fails(AgilityStatus.NotFound, () => on.Guard.Migrate(on.Client, recipe, "csharp-nobody"));
    }

    /// <summary>
    /// Before the key is made the program's own failure comes back; after it, the new key. Then it goes on with the same
    /// one, or says which there are.
    /// </summary>
    [Theory]
    [InlineData("dek")]
    [InlineData("signing")]
    public void AMigrationStoppedAtEachRequestGoesOn(string recipe)
    {
        uint makes = recipe == "dek" ? Operation.Create : Operation.CreateKeyPair;
        int before = 0;
        int unfinished = 0;
        int continued = 0;
        bool ended = false;
        using Connected on = On();
        for (int number = 0; number < 200 && !ended; number++)
        {
            string name = $"csharp-{recipe}-{number}";
            Id old = Old(on, recipe, name);
            int from = number;
            // Refused by the hook, or with what is not of the client.
            var error = new InvalidCastException("the program stopped");
            bool serious = number % 2 == 1;
            on.Before = _ => !serious && on.Sent.Count >= from ? Verdict.Refuse("the program stopped") : null;
            Rotated migrated;
            try
            {
                migrated = Steps.Run(
                    on.Guard,
                    on.Client.Version,
                    request => serious && on.Sent.Count >= from ? throw error : on.Client.SendRaw(request),
                    on.Client.Batch,
                    Steps.Migrate,
                    recipe,
                    name).Rotated!;
            }
            catch (Exception stopped) when (stopped is KmipException || ReferenceEquals(stopped, error))
            {
                Assert.Equal(serious, ReferenceEquals(stopped, error));
                Assert.DoesNotContain(makes, on.Sent);
                before++;
                continue;
            }
            finally
            {
                on.Before = null;
            }
            Assert.Contains(makes, on.Sent);
            Id id = migrated.Created.UniqueIdentifier;
            ended = migrated.Problems.Count == 0;
            if (ended)
            {
                continue;
            }
            Assert.Equal(from, on.Sent.Count);
            Assert.Contains(migrated.Problems, problem => problem.Message.Contains("the program stopped"));
            if (migrated.Problems.All(problem => problem.Kind != RotationProblemKind.NameNotMoved))
            {
                Assert.Equal(id, on.Guard.Key(on.Client, name));
                continue;
            }
            try
            {
                Rotated? again = on.Guard.Migrate(on.Client, recipe, name);
                Assert.True(again is null || again.Created.UniqueIdentifier == id);
                Assert.Equal(id, on.Guard.Key(on.Client, name));
                continued++;
            }
            catch (AgilityException why)
            {
                Assert.Equal(AgilityStatus.Unfinished, why.Status);
                Assert.Equal(old, why.Unfinished!.Named);
                Assert.Equal([old], why.Unfinished.Replaced);
                Assert.Equal([id], why.Unfinished.Waiting);
                Assert.Contains(old.Text!, why.Message);
                Assert.Null(why.Checks);
                unfinished++;
            }
        }
        Assert.True(ended && before >= 3 && unfinished >= 1 && continued >= 2, $"{ended} {before} {unfinished} {continued}");
    }

    [Fact]
    public void DataIsEncryptedAgainInsideTheServer()
    {
        using Connected on = On();
        Encrypted kept = Kept(on, "csharp-inside");
        Item gcm = Gcm();
        Encrypted moved = on.Guard.Reencrypt(
            on.Client, "dek", "csharp-inside", kept, new ReencryptOptions { CryptographicParameters = gcm })!;
        // Two requests, and four, in one message, which the hook saw once.
        Assert.Equal([2, 2, 4], on.Items.Where(count => count > 1).Order());
        Assert.Equal(on.Guard.Key(on.Client, "csharp-inside"), moved.UniqueIdentifier);
        Assert.Equal(Shelf, moved.AuthenticatedEncryptionAdditionalData);
        Assert.Equal(gcm, moved.CryptographicParameters);
        Assert.NotEqual(kept, moved);
        Assert.Equal(kept, kept with { Data = [.. kept.Data] });
        Reads(on, moved);
        // That key did it already.
        Assert.Null(on.Guard.Reencrypt(on.Client, "dek", "csharp-inside", moved));
        // The server refuses data that is not whole: the client's own exception.
        Encrypted wrong = kept with { AuthenticatedEncryptionTag = new byte[16] };
        foreach (bool through in new[] { false, true })
        {
            Assert.ThrowsAny<KmipException>(() => on.Guard.Reencrypt(
                on.Client,
                "dek",
                "csharp-inside",
                wrong,
                new ReencryptOptions { CryptographicParameters = gcm, ThroughTheClient = through }));
        }
    }

    [Fact]
    public void ThePlaintextComesOnlyIfTheProgramSaysSo()
    {
        using Connected on = On(TestServer.Get().Forgets);
        Encrypted kept = Kept(on, "csharp-through");
        var options = new ReencryptOptions { CryptographicParameters = Gcm() };
        Fails(AgilityStatus.PlaintextNeeded, () => on.Guard.Reencrypt(
            on.Client, "dek", "csharp-through", kept, options));
        Reads(on, on.Guard.Reencrypt(
            on.Client, "dek", "csharp-through", kept, options with { ThroughTheClient = true })!);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DataWithoutATagIsWrong(bool through)
    {
        // The first server authenticates nothing, so nor the additional data.
        using Connected on = On(TestServer.Get().Port);
        string name = $"csharp-wrong-{through}";
        Encrypted kept = Kept(on, name) with { CryptographicParameters = null };
        var options = new ReencryptOptions { ThroughTheClient = through };
        Fails(AgilityStatus.Refused, () => on.Guard.Reencrypt(on.Client, "dek", name, kept, options));
        // Also if the program says that this key encrypts without one.
        Fails(AgilityStatus.WrongData, () => on.Guard.Reencrypt(
            on.Client, "dek", name, kept, options with { OldKeys = [new OldKey(kept.Id)] }));
    }

    private static IEnumerable<SignatureState> States(IEnumerable<SignatureCheck> checks) => checks.Select(check => check.State);

    [Fact]
    public void TwoSignatures()
    {
        SignatureState[] good = [SignatureState.Valid, SignatureState.Valid];
        SignatureState[] half = [SignatureState.Valid, SignatureState.Invalid];
        using Connected on = On();
        Id privateKey = on.Make("signing", "csharp-one");
        on.Make("classic", "csharp-two");
        Item sha256 = new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem();
        var one = new SignWith("signing", "csharp-one");
        var two = new SignWith("classic", "csharp-two", sha256);
        Fails(AgilityStatus.Refused, () => on.Guard.SignDual(on.Client, [one, one], Order));
        Assert.Throws<ArgumentException>(() => on.Guard.SignDual(on.Client, [one], Order));
        IReadOnlyList<KeySignature> signed = on.Guard.SignDual(on.Client, [one, two], Order);
        Assert.Equal(on.Guard.Key(on.Client, "csharp-one" + Guard.PublicSuffix), signed[0].PublicKey);
        Assert.Null(signed[0].CryptographicParameters);
        Assert.Equal(sha256, signed[1].CryptographicParameters);
        Assert.Equal(good, States(on.Guard.VerifyDual(on.Client, Order, signed)));
        KmipVersion version = on.Client.Version;
        IReadOnlyList<KeySignature> again =
            CommonCasesTest.ByHand(on.Guard.SignDualSteps(version, [one, two], Order), on.Client);
        Assert.Equal(good, States(CommonCasesTest.ByHand(on.Guard.VerifyDualSteps(version, Order, again), on.Client)));

        KeySignature[] altered = [signed[0], signed[1] with { Signature = new byte[2] }];
        AgilityException why = Fails(AgilityStatus.NotVerified, () => on.Guard.VerifyDual(on.Client, Order, altered));
        Assert.Equal(half, States(why.Checks!));
        Assert.Null(why.Unfinished);
        var enough = new VerifyOptions { OneIsEnough = true };
        Assert.Equal(half, States(on.Guard.VerifyDual(on.Client, Order, altered, enough)));
        // The same one twice: none is looked at.
        Assert.Null(Fails(
            AgilityStatus.NotVerified,
            () => on.Guard.VerifyDual(on.Client, Order, [signed[0], signed[0]], enough)).Checks);

        on.Put(Policy.FromYaml("""
            format: 1
            name: strict
            rules:
              - {rule: no-rsa, field: Cryptographic Algorithm, deny: [RSA]}

            """));
        SignatureCheck denied = Fails(
            AgilityStatus.NotVerified, () => on.Guard.VerifyDual(on.Client, Order, signed)).Checks![1];
        Assert.Equal(SignatureState.Denied, denied.State);
        Assert.Contains("no-rsa", denied.Why);
        Assert.Equal(good, States(on.Guard.VerifyDual(on.Client, Order, signed, new VerifyOptions { AcceptDenied = true })));
        on.Put(Of(256, "Ed25519"));

        // More than a TTLV message has by default, and nothing; null is no data.
        foreach (byte[] data in new[] { new byte[(16 << 20) + 1], [] })
        {
            Assert.Equal(good, States(on.Guard.VerifyDual(on.Client, data, on.Guard.SignDual(on.Client, [one, two], data))));
        }
        Assert.Throws<ArgumentNullException>(() => on.Guard.SignDual(on.Client, [one, two], null!));
        Assert.Throws<ArgumentNullException>(() => on.Guard.VerifyDual(on.Client, null!, signed));

        // The private key alone, whatever is accepted.
        on.Client.Send(new RevokeRequest
        {
            UniqueIdentifier = privateKey,
            RevocationReason = Structures.RevocationReason(RevocationReasonCode.KeyCompromise),
        });
        IReadOnlyList<SignatureCheck> checks = Fails(AgilityStatus.NotVerified, () => on.Guard.VerifyDual(
            on.Client, Order, signed, new VerifyOptions { AcceptDenied = true, WithoutPrivateKey = true })).Checks!;
        Assert.Equal([SignatureState.Unknown, SignatureState.Valid], States(checks));
        Assert.Contains("Compromised", checks[0].Why);
    }

    [Fact]
    public void ACheckOfANewerLibraryIsNotValid() => Assert.Equal(
        [
            SignatureState.Unknown, SignatureState.Valid, SignatureState.Invalid, SignatureState.Denied,
            SignatureState.Unknown, SignatureState.Unknown,
        ],
        new uint[] { 0, 1, 2, 3, 4, 99 }.Select(number => SignatureCheck.Of(number, 0).State));

    /// <summary>What makes no key ends at once, with the program's own.</summary>
    [Fact]
    public unsafe void WhatIsNotOfTheClientEndsTheOthersAndAGuardClosedDoesNot()
    {
        using Connected on = On();
        Encrypted kept = Kept(on, "csharp-error");
        var error = new OutOfMemoryException("of the machine");
        int asked = 0;
        Batch Thrown()
        {
            asked++;
            throw error;
        }
        Assert.Same(error, Assert.Throws<OutOfMemoryException>(() => Steps.Run(
            on.Guard,
            on.Client.Version,
            request => on.Client.SendRaw(request),
            Thrown,
            Steps.Reencrypt,
            "dek",
            "csharp-error",
            (arena, task) =>
            {
                task->Encrypted = kept.Write(arena);
                task->CryptographicParameters = Steps.Parameters(arena, Gcm());
            })));
        Assert.Equal(1, asked);

        Old(on, "dek", "csharp-closed");
        Rotated migrated = Steps.Run(
            on.Guard,
            on.Client.Version,
            request =>
            {
                Item answer = on.Client.SendRaw(request);
                if (request.Operation == Operation.Create)
                {
                    on.Guard.Dispose();
                }
                return answer;
            },
            on.Client.Batch,
            Steps.Migrate,
            "dek",
            "csharp-closed").Rotated!;
        // Closed, the hook of the guard refuses the rest.
        Assert.Contains(migrated.Problems, problem => problem.Message.Contains("closed"));
    }
}
