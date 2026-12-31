#nullable enable

using System;
using System.Linq;
using KmipKit.Spec;
using Xunit;
using static KmipKit.Agility.Tests.Connected;

namespace KmipKit.Agility.Tests;

/// <summary>
/// The certificates of a server and their renewal, with the client of the core's package and no guard, against a server
/// that is an authority.
/// </summary>
public sealed class CertificatesTest
{
    private static readonly TimeSpan Month = TimeSpan.FromDays(30);

    private static Client Connect(Func<Item, Verdict>? hook = null)
    {
        ClientOptions options = TestServer.Get().Options(TestServer.Get().Certificates());
        return Client.Connect(hook is null ? options : options.WithRequestHook(message => hook(message)));
    }

    private static InventoryCertificate Named(Client client, string name) =>
        Assert.Single(Certificates.List(client, Month).Certificates, one => one.Names.Contains(name));

    [Fact]
    public void TheListSaysWhichExpire()
    {
        using Client client = Connect();
        CertificateInventory found = Certificates.List(client, Month, 1);
        Assert.True(found.Complete);
        Assert.Equal(3, found.Certificates.Count);
        InventoryCertificate web = Named(client, "web");
        Assert.True(web.Expiring);
        Assert.Equal("CN=web.example.com, O=Example", web.Subject);
        Assert.Equal("CN=Fake authority", web.Issuer);
        Assert.Equal("1234", web.SerialNumber);
        Assert.Equal(State.Active, web.State);
        Assert.InRange(web.NotAfter!.Value, DateTimeOffset.UtcNow.AddDays(9), DateTimeOffset.UtcNow.AddDays(11));
        Assert.True(web.NotBefore < DateTimeOffset.UtcNow);
        Assert.NotNull(web.PublicKey);
        Assert.Null(web.ReplacedBy);
        Assert.Null(web.Error);
        InventoryCertificate shop = Named(client, "shop");
        Assert.False(shop.Expiring);
        Assert.Equal(["DNS:shop.example.com", "DNS:www.shop.example.com"], shop.AlternativeNames);
        InventoryCertificate broken = Named(client, "broken");
        Assert.Null(broken.Expiring);
        Assert.Null(broken.NotAfter);
        Assert.NotNull(broken.Error);
        Assert.Throws<ArgumentOutOfRangeException>(() => Certificates.List(client, -Month));
    }

    [Fact]
    public void TheCbomHasThemAndNeedsNoPolicy()
    {
        using Client client = Connect();
        InventoryCertificate web = Named(client, "web");
        Assert.Equal(("ecdsa-with-SHA256", "EC", 256), (web.SignatureAlgorithm, web.KeyAlgorithm, web.KeyLength));
        Inventory keys = Inventory.Read(client, 1);
        Assert.True(keys.Complete);
        Assert.Equal(2, keys.Keys.Count);
        Assert.All(keys.Keys, key =>
        {
            Assert.Equal((State.Active, null, MadeUnder.NotAsked), (key.State, key.Error, key.MadeUnder));
            Assert.Equal(new RulesToday(RulesAnswer.NotAsked, null, null, null), key.Today);
            Assert.Empty(key.Policies);
            Assert.Null(key.Recipe);
            Assert.Null(key.Due);
        });
        Assert.Contains(",web-key,Active,,256,unknown,,,,,,", keys.Csv(), StringComparison.Ordinal);
        Assert.DoesNotContain("kmipkit:rules-today", keys.Cbom(), StringComparison.Ordinal);
        Assert.DoesNotContain("\"certificate\"", keys.Cbom(), StringComparison.Ordinal);

        CertificateInventory found = Certificates.List(client, TimeSpan.Zero);
        string cbom = keys.Cbom(found);
        Assert.Contains("CN=web.example.com, O=Example", cbom, StringComparison.Ordinal);
        Assert.Contains($"\"subjectPublicKeyRef\": \"key:{web.PublicKey}\"", cbom, StringComparison.Ordinal);
        CertificateInventory made = new(found.Certificates, true);
        Assert.Equal(found, made);
        // Those there are now, and not those that were read.
        Assert.Equal(cbom, keys.Cbom(made));
        Assert.Equal(keys.Cbom(), keys.Cbom(new CertificateInventory([], true)));
        Assert.Throws<ArgumentOutOfRangeException>(() => Inventory.Read(client, -1));
    }

    [Fact]
    public void TheSameKeyAndANewOne()
    {
        using Client client = Connect();
        Id old = Named(client, "web").UniqueIdentifier;
        Renewed renewed = Certificates.Renew(client, old);
        Assert.Empty(renewed.Problems);
        Assert.Equal(["web"], renewed.Created.Names);
        Assert.Equal(old, renewed.Replaced.UniqueIdentifier);
        Assert.Equal(State.Active, renewed.Replaced.State);
        Id id = renewed.Created.UniqueIdentifier;
        Assert.Equal(id, renewed.Replaced.ReplacedBy);
        Assert.Equal(id, Certificates.Renew(client, old).Created.UniqueIdentifier);
        Assert.Equal(id, CommonCasesTest.ByHand(Certificates.RenewSteps(client.Version, old), client).Created.UniqueIdentifier);

        string key = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256, KeyPurpose.Sign).Send().PublicKeyUniqueIdentifier!.ToString()!;
        // Without the O of the old one: it does not take the name.
        Renewed wrong = Certificates.Renew(client, id, new RenewOptions
        {
            PublicKey = key,
            Offset = TimeSpan.FromHours(1),
            Attributes = [Item.Text(Tag.CertificateSubjectCn, "web.example.com")],
        });
        Assert.Equal(RotationProblemKind.NotAsReplaced, wrong.Problems[0].Kind);
        Assert.Equal(key, wrong.Created.PublicKey);
        Assert.Equal(["web" + Certificates.RenewingSuffix], wrong.Created.Names);
        Assert.Equal(["web"], wrong.Replaced.Names);

        // Out of use, it replaces nothing: the old one warns again.
        client.Revoke(id, Structures.RevocationReason(RevocationReasonCode.Superseded)).Send();
        Assert.True(Assert.Single(Certificates.List(client, Month).Certificates, one => one.UniqueIdentifier == old).Expiring);
        Fails(AgilityStatus.Refused, () => Certificates.Renew(client, old));
    }

    [Fact]
    public void WhatCannotBeRenewed()
    {
        using Client client = Connect();
        Id broken = Named(client, "broken").UniqueIdentifier;
        Fails(AgilityStatus.NotKnown, () => Certificates.Renew(client, broken));
        Id web = Named(client, "web").UniqueIdentifier;
        Fails(AgilityStatus.Refused, () => Certificates.Renew(
            client, web, new RenewOptions { CertificateRequest = [1, 2, 3] }));
        Assert.ThrowsAny<KmipException>(() => Certificates.Renew(client, "no such one"));
    }

    [Fact]
    public void AnErrorAfterTheReCertifyLosesNothing()
    {
        bool made = false;
        using Client client = Connect(message =>
        {
            if (made)
            {
                throw new InvalidOperationException("a mistake of the program");
            }
            made = message.Find(Tag.Operation)!.EnumerationValue == Operation.ReCertify;
            return Verdict.Send();
        });
        Id old = Named(client, "web").UniqueIdentifier;
        Renewed renewed = Certificates.Renew(client, old);
        Assert.Contains(renewed.Problems, problem => problem.Kind == RotationProblemKind.Unread);
        made = false;
        // Called again, it goes on with the same one.
        Renewed again = Certificates.Renew(client, old);
        Assert.Equal(renewed.Created.UniqueIdentifier, again.Created.UniqueIdentifier);
        Assert.Empty(again.Problems);
    }
}
