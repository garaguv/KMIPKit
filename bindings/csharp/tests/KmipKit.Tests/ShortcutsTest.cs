#nullable enable

using System;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ShortcutsTest
{
    [Fact]
    public void ExercisesKeyAttributesCryptoAndLifecycleShortcuts()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());

        // CreateAesKey + Validate + Preview
        var createCall = client.CreateAesKey(256)
            .WithName("csharp-shortcut-aes")
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .WithAttribute(Item.Text(Tag.ContactInformation, "ops@example.com"));
        createCall.Validate();
        Assert.Contains("Create", createCall.Preview());

        Id keyId = createCall.Send().UniqueIdentifier!;

        // GetAttributes shortcut (the test server includes a non-standard Short Unique Identifier attribute)
        var attrs = client.GetAttributes(keyId)
            .WithAttribute(Tag.State)
            .WithAttribute(Tag.ContactInformation)
            .WithCall(new Call().WithUnreadableAttributes(UnreadableAttributes.Keep))
            .Send();
        Assert.Equal(State.PreActive, attrs.Attributes?.First(Tag.State)?.EnumerationValue);

        // AddAttribute, ModifyAttribute, DeleteAttribute
        client.AddAttribute(keyId, Item.Text(Tag.ObjectGroup, "tier-1")).Send();
        client.ModifyAttribute(keyId, Item.Text(Tag.ContactInformation, "sec@example.com")).Send();
        client.DeleteAttribute(keyId, Tag.ContactInformation).Send();

        // Locate shortcut
        var located = client.Locate().WithName("csharp-shortcut-aes").WithMaximumItems(10).Send();
        Assert.Contains(keyId, located.UniqueIdentifiers ?? []);

        // Activate + Encrypt/Decrypt shortcut
        client.Activate(keyId).Send();
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("shortcut crypto payload");
        var enc = client.Encrypt(keyId, plaintext).Send();
        Assert.NotNull(enc.Data);
        var dec = client.Decrypt(keyId, enc.Data!)
            .With(r => { if (enc.IvCounterNonce is not null) r.IvCounterNonce = enc.IvCounterNonce; })
            .Send();
        Assert.Equal(plaintext, dec.Data);

        // Register shortcut
        byte[] rawSecret = new byte[32];
        Random.Shared.NextBytes(rawSecret);
        Item symObj = Structures.SymmetricKey(Structures.KeyBlock(
            KeyFormatType.Raw, rawSecret, CryptographicAlgorithm.Aes, 256));
        Id regId = client.Register(symObj).WithName("csharp-registered").WithUsage(CryptographicUsageMask.Encrypt).Send().UniqueIdentifier!;
        Assert.False(string.IsNullOrEmpty(regId.Text));

        // Invalid Register argument
        var badReg = Assert.Throws<KmipLibraryException>(() => client.Register(Item.Text(Tag.NameValue, "not-an-object")));
        Assert.Equal(ErrorKind.InvalidArgument, badReg.Kind);

        // Validate & preview shortcuts for operations not implemented by the fake test server
        var pairCall = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048)
            .WithName("csharp-rsa-signing", "csharp-rsa-verifying")
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        pairCall.Validate();
        Assert.Contains("CreateKeyPair", pairCall.Preview());
        // A name is of one object: each key has its own.
        Assert.Contains("csharp-rsa-signing", pairCall.Preview());
        Assert.Contains("csharp-rsa-verifying", pairCall.Preview());

        var rekeyCall = client.ReKey(keyId).WithName("csharp-shortcut-aes-v2");
        rekeyCall.Validate();
        Assert.Contains("ReKey", rekeyCall.Preview());

        byte[] msg = System.Text.Encoding.UTF8.GetBytes("sign me");
        var sigParams = new CryptographicParameters()
            .WithHashingAlgorithm(HashingAlgorithm.Sha256)
            .WithPaddingMethod(PaddingMethod.Pkcs1V1_5);
        client.Sign(keyId, msg).WithParameters(sigParams).Validate();
        client.SignatureVerify(keyId, msg, [1, 2, 3]).WithParameters(sigParams).Validate();
        client.Mac(keyId, msg).Validate();
        client.MacVerify(keyId, msg, [1, 2, 3]).Validate();
        client.Certify(keyId).WithName("cert-1").Validate();
        client.ReKeyKeyPair(keyId).Validate();

        // Cleanup via Retire (with and without known state)
        var reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
        client.Retire(keyId, reason).WithState(State.Active).Send();
        client.Retire(regId, reason).Send();
    }
    /// <summary>What an earlier request of a batch produced, in place of the bytes.</summary>
    [Fact]
    public void TheDataMayBeTheOutputOfAnEarlierRequest()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());
        using var pool = AsyncPool.Open(server.Options(), 1);
        OperationData output = OperationData.OutputOf(Data.Decrypt);
        byte[] other = [1, 2, 3];

        void Same(Request form, Request made, string sent)
        {
            Assert.Equal(form.ToString(), made.ToString());
            Assert.Equal(client.PreviewRequest(form), sent);
        }
        var encrypt = new EncryptRequest { UniqueIdentifier = "k", Data = output };
        Same(encrypt, client.Encrypt("k", output).Request, client.Encrypt("k", output).Preview());
        Same(encrypt, pool.Encrypt("k", output).Request, pool.Encrypt("k", output).Preview());
        var decrypt = new DecryptRequest { UniqueIdentifier = "k", Data = output };
        Same(decrypt, client.Decrypt("k", output).Request, client.Decrypt("k", output).Preview());
        Same(decrypt, pool.Decrypt("k", output).Request, pool.Decrypt("k", output).Preview());
        var sign = new SignRequest { UniqueIdentifier = "k", Data = output };
        Same(sign, client.Sign("k", output).Request, client.Sign("k", output).Preview());
        Same(sign, pool.Sign("k", output).Request, pool.Sign("k", output).Preview());
        var verify = new SignatureVerifyRequest { UniqueIdentifier = "k", Data = output, SignatureData = other };
        Same(verify, client.SignatureVerify("k", output, other).Request, client.SignatureVerify("k", output, other).Preview());
        Same(verify, pool.SignatureVerify("k", output, other).Request, pool.SignatureVerify("k", output, other).Preview());
        var mac = new MacRequest { UniqueIdentifier = "k", Data = output };
        Same(mac, client.Mac("k", output).Request, client.Mac("k", output).Preview());
        Same(mac, pool.Mac("k", output).Request, pool.Mac("k", output).Preview());
        var macVerify = new MacVerifyRequest { UniqueIdentifier = "k", Data = output, MacData = other };
        Same(macVerify, client.MacVerify("k", output, other).Request, client.MacVerify("k", output, other).Preview());
        Same(macVerify, pool.MacVerify("k", output, other).Request, pool.MacVerify("k", output, other).Preview());

        Assert.Throws<ArgumentNullException>(() => client.Encrypt("k", null!));
        Assert.Throws<ArgumentNullException>(() => client.Encrypt("k", (OperationData)null!));
    }

    /// <summary>A client of the program that writes only how a request is sent has a method for each operation.</summary>
    [Fact]
    public void AClientOfTheProgramHasAMethodForEachOperation()
    {
        var one = new Sends();
        using var cancel = new CancellationTokenSource();
        foreach (Type of in new[] { typeof(IOperations), typeof(IAsyncOperations) })
        {
            MethodInfo[] methods = of.GetMethods().Where(each => !each.IsAbstract).ToArray();
            Assert.Equal(66, methods.Length);
            foreach (MethodInfo method in methods)
            {
                object request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
                bool waits = of == typeof(IOperations);
                method.Invoke(one, waits ? [request] : [request, cancel.Token]);
                Assert.Same(request, one.Last);
                Assert.Equal(waits ? default : cancel.Token, one.Token);
            }
        }
    }

    private sealed class Sends : IOperations, IAsyncOperations
    {
        internal object? Last { get; private set; }
        internal CancellationToken Token { get; private set; }

        public TResponse Send<TResponse>(Request<TResponse> request)
            where TResponse : Response
        {
            (Last, Token) = (request, default);
            return null!;
        }

        public Task<TResponse> SendAsync<TResponse>(Request<TResponse> request, CancellationToken cancellationToken = default)
            where TResponse : Response
        {
            (Last, Token) = (request, cancellationToken);
            return Task.FromResult<TResponse>(null!);
        }
    }

    /// <summary>
    /// What a client of the program has of the shortcuts whose data is an OperationData, if it writes only the others.
    /// </summary>
    [Fact]
    public void AClientOfTheProgramHasTheShortcutsOfAnOperationData()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());
        using var pool = AsyncPool.Open(server.Options(), 1);
        Assert.Equal(12, HasItsOwn<IShortcuts>(client));
        Assert.Equal(12, HasItsOwn<IAsyncShortcuts>(pool));
    }

    private static int HasItsOwn<T>(T real) where T : class
    {
        T other = DispatchProxy.Create<T, Forwards>();
        ((Forwards)(object)other).To = real;
        int seen = 0;
        foreach (MethodInfo method in typeof(T).GetMethods().Where(each => !each.IsAbstract))
        {
            object?[] arguments = method.GetParameters().Select(each => (object?)(each.ParameterType.Name switch
            {
                "String" => "a-key",
                "Id" => Id.Of("a-key"),
                "OperationData" => OperationData.Of([1, 2, 3]),
                _ => new byte[] { 4, 5 },
            })).ToArray();
            Assert.Equal(Request(method.Invoke(real, arguments)!), Request(ItsOwn(method, other, arguments)));
            arguments[1] = null;
            Assert.IsType<ArgumentNullException>(
                Assert.Throws<TargetInvocationException>(() => ItsOwn(method, other, arguments)).InnerException);
            seen++;
        }
        return seen;

        static string Request(object call) => call.GetType().GetProperty("Request")!.GetValue(call)!.ToString()!;
    }

    /// <summary>Calls the method that the interface writes, and not that of the class of <paramref name="on"/>.</summary>
    private static object ItsOwn(MethodInfo method, object on, object?[] arguments)
    {
        Type type = Expression.GetDelegateType([.. method.GetParameters().Select(each => each.ParameterType), method.ReturnType]);
        var body = (Delegate)Activator.CreateInstance(type, on, method.MethodHandle.GetFunctionPointer())!;
        return body.DynamicInvoke(arguments)!;
    }

    /// <summary>Gives each call to another.</summary>
    public class Forwards : DispatchProxy
    {
        internal object To { get; set; } = null!;

        protected override object? Invoke(MethodInfo? method, object?[]? arguments) =>
            method!.Invoke(To, BindingFlags.DoNotWrapExceptions, null, arguments, null);
    }
}
