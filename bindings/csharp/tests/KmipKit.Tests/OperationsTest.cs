#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;
using Line = KmipKit.Tests.TypesTest.Line;

namespace KmipKit.Tests;

/// <summary>Every operation, with every field: tests/operations.txt, which Rust wrote.</summary>
public sealed class OperationsTest
{
    static OperationsTest() => TestServer.EnsureLibraryLoaded();

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    /// <summary>The fields a version has, those it refuses with what the error says, and why it refuses the operation.</summary>
    private sealed class Sample
    {
        public List<Line> Lines { get; } = new();
        public List<(Line Line, string Why)> Without { get; } = new();
        public string? Refused { get; set; }
        public string Payload { get; set; } = "";
    }

    /// <summary>The samples of a version by what they are ("Create request").</summary>
    private static Dictionary<string, Sample> Samples(KmipVersion version)
    {
        string number = version.ToString()[1..].Replace('_', '.');
        var samples = new Dictionary<string, Sample>();
        var last = new Sample();
        Line? without = null;
        foreach (string text in File.ReadLines(
            Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-ffi", "tests", "operations.txt")))
        {
            if (text.StartsWith('['))
            {
                string[] words = text[1..^1].Split(' ');
                last = new Sample();
                if (words.Skip(2).Contains(number))
                {
                    samples.Add($"{words[0]} {words[1]}", last);
                }
            }
            else if (text.StartsWith("refused: ", StringComparison.Ordinal))
            {
                string why = text["refused: ".Length..];
                if (without is null)
                {
                    last.Refused = why;
                }
                else
                {
                    last.Without.Add((without, why));
                }
                without = null;
            }
            else if (text.StartsWith('='))
            {
                last.Payload = text[2..];
            }
            else if (text.Length > 0 && text[0] != '#')
            {
                bool refused = text.StartsWith("without ", StringComparison.Ordinal);
                string[] parts = (refused ? text["without ".Length..] : text).Split(' ', 3);
                var line = new Line(parts[0], parts[1], parts[2]);
                if (refused)
                {
                    without = line;
                }
                else
                {
                    last.Lines.Add(line);
                }
            }
        }
        return samples;
    }

    /// <summary>The operations the version has.</summary>
    private static List<string> Operations(Dictionary<string, Sample> samples)
    {
        var names = samples.Keys.Where(name => name.EndsWith(" response", StringComparison.Ordinal))
            .Select(name => name.Split(' ')[0]).ToList();
        Assert.True(names.Count >= 50, $"{names.Count} operations");
        return names;
    }

    private static object Value(Line line, Type type) => line.Kind switch
    {
        "data" => OperationData.Of(Convert.FromHexString(line.Value)),
        "attribute" or "object" => TypesTest.ItemOf(line.Value),
        _ => TypesTest.Value(line, type),
    };

    private static object Build(string operation, IEnumerable<Line> lines)
    {
        Type type = typeof(Client).Assembly.GetType($"KmipKit.{operation}Request", throwOnError: true)!;
        object request = Activator.CreateInstance(type)!;
        foreach (Line line in lines)
        {
            PropertyInfo property = TypesTest.Property(type, line.Field);
            object value = Value(line, property.PropertyType);
            property.SetValue(request, value);
            // The method of its name does the same, and gives the request.
            if (type.GetMethod($"With{property.Name}", [property.PropertyType]) is { } with)
            {
                property.SetValue(request, Other(property.PropertyType, value));
                Assert.Same(request, with.Invoke(request, [value]));
            }
        }
        return request;
    }

    /// <summary>A value that is not the one given.</summary>
    private static object? Other(Type type, object value) =>
        !type.IsValueType ? null : value is bool said && type == typeof(bool) ? !said : Activator.CreateInstance(type);

    private static object Invoke(MethodInfo method, object on, params object?[] with) =>
        method.Invoke(on, BindingFlags.DoNotWrapExceptions, null, with, CultureInfo.InvariantCulture)!;

    /// <summary>Calls the method of <paramref name="on"/> that is of the operation.</summary>
    private static object Call(object on, object request)
    {
        return on is Client client ? client.Send((dynamic)request) : ((AsyncPool)on).SendAsync((dynamic)request);
    }

    /// <summary>Calls a method that takes a request or a receipt of any operation.</summary>
    private static object CallGeneric(object on, string name, object with)
    {
        Type response = with.GetType() is { IsGenericType: true } receipt
            ? receipt.GetGenericArguments()[0]
            : with.GetType().BaseType!.GetGenericArguments()[0];
        MethodInfo method = on.GetType().GetMethods().First(each => each.Name == name && each.IsGenericMethod
            && each.GetParameters().Length == 1);
        return Invoke(method.MakeGenericMethod(response), on, with);
    }

    /// <summary>
    /// The request that a shortcut started, with the fields that it leaves empty; it is sent with <c>Send</c>.
    /// </summary>
    private static object Complete(object started, IEnumerable<Line> lines)
    {
        object request = started.GetType().GetProperty("Request")!.GetValue(started)!;
        foreach (Line line in lines)
        {
            PropertyInfo property = TypesTest.Property(request.GetType(), line.Field);
            if (property.GetValue(request) is null or 0u or 0 or 0L)
            {
                property.SetValue(request, Value(line, property.PropertyType));
            }
        }
        return request;
    }

    private static object Send(object started) => Invoke(started.GetType().GetMethod("Send", Type.EmptyTypes)!, started);

    private static void Check(string operation, Sample sample, object response)
    {
        Type type = response.GetType();
        Assert.Equal($"{operation}Response", type.Name);
        PropertyInfo[] own = type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly);
        Assert.Equal(sample.Lines.Count + sample.Without.Count, own.Length);
        foreach (Line line in sample.Lines)
        {
            PropertyInfo property = TypesTest.Property(type, line.Field);
            object? read = property.GetValue(response);
            object value = Value(line, property.PropertyType);
            Assert.True(Show.Same(value, read), $"{operation}.{line.Field}: {read}");
            // With another value in it a response is not equal, and with the first one is again.
            MethodInfo with = type.GetMethod($"With{property.Name}", [property.PropertyType])!;
            object changed = with.Invoke(response, [Other(property.PropertyType, value)])!;
            Assert.False(response.Equals(changed), $"{operation}.{line.Field}");
            Assert.Equal(response, with.Invoke(changed, [value]));
        }
        foreach ((Line line, _) in sample.Without)
        {
            object? read = TypesTest.Property(type, line.Field).GetValue(response);
            Assert.True(read is null or 0u or ICollection { Count: 0 }, $"{operation}.{line.Field}: {read}");
        }
        Assert.Equal([Item.Integer(0x540001, 7)], ((Response)response).Extensions);
    }

    private static ClientOptions Options(KmipVersion version)
    {
        TestServer server = TestServer.Get();
        ClientOptions options = server.Options();
        options.Port = ushort.Parse(server.Ask("operations")["operations ".Length..], CultureInfo.InvariantCulture);
        options.Version = version;
        return options;
    }

    [Fact]
    public async Task CommonOperationsInEveryForm()
    {
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            Dictionary<string, Sample> samples = Samples(version);
            ClientOptions options = Options(version);
            using Client client = Client.Connect(options);
            using Pool pool = Pool.Open(options, 1);
            using AsyncPool async = AsyncPool.Open(options, 1);
            int shortcuts = 0;
            foreach (string operation in Operations(samples))
            {
                Sample sample = samples[$"{operation} response"];
                object request = Build(operation, samples[$"{operation} request"].Lines);
                object response = Call(client, request);
                Check(operation, sample, response);
                using (Client lent = pool.Acquire())
                {
                    object other = Call(lent, request);
                    Check(operation, sample, other);
                    Assert.True(response.Equals(other), operation);
                    Assert.Equal(response.GetHashCode(), other.GetHashCode());
                }
                var task = (Task)Call(async, request);
                await task.WaitAsync(Limit);
                Check(operation, sample, task.GetType().GetProperty("Result")!.GetValue(task)!);
                object last = request;
                if (OperationStarts.Of(client, request) is { } started)
                {
                    List<Line> lines = samples[$"{operation} request"].Lines;
                    last = Complete(started, lines);
                    Check(operation, sample, Send(started));
                    using (Client lent = pool.Acquire())
                    {
                        Check(operation, sample, Call(lent, last));
                    }
                    object startedAsync = OperationStarts.Of(async, request)!;
                    Complete(startedAsync, lines);
                    var answer = (Task)Send(startedAsync);
                    await answer.WaitAsync(Limit);
                    Check(operation, sample, answer.GetType().GetProperty("Result")!.GetValue(answer)!);
                    shortcuts++;
                }
                using Batch batch = client.Batch();
                object[] receipts = [CallGeneric(batch, "Add", request), CallGeneric(batch, "Add", last)];
                BatchResults results = batch.Send();
                foreach (object receipt in receipts)
                {
                    Check(operation, sample, CallGeneric(results, "Get", receipt));
                }
            }
            Assert.True(shortcuts > 30, $"{shortcuts} shortcuts");
        }
    }

    [Fact]
    public void CommonOperationsRefusedByAVersion()
    {
        int refused = 0;
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            Dictionary<string, Sample> samples = Samples(version);
            using Client client = Client.Connect(Options(version));
            var requests = samples.Where(each => each.Key.EndsWith(" request", StringComparison.Ordinal)).ToList();
            Assert.Equal(66, requests.Count);
            foreach (var (name, sample) in requests)
            {
                string operation = name.Split(' ')[0];
                var wrong = sample.Refused is { } whole
                    ? [(sample.Lines, whole)]
                    : sample.Without.Select(each => (Lines: sample.Lines.Append(each.Line).ToList(), each.Why)).ToList();
                foreach ((List<Line> lines, string why) in wrong)
                {
                    var error = Assert.ThrowsAny<KmipException>(() => Call(client, Build(operation, lines)));
                    Assert.Equal(ErrorKind.InvalidRequest, error.Kind);
                    Assert.Contains(why, error.Message);
                    refused++;
                }
            }
        }
        Assert.True(refused > 20, $"{refused} refused");
    }

    private sealed class Keeps : ITransport
    {
        public List<Item> Sent { get; } = new();

        public byte[] Exchange(byte[] request)
        {
            Sent.Add(Item.Decode(Encoding.Ttlv, request));
            return Kmip.Respond(new Handler(), request).Bytes;
        }
    }

    [Fact]
    public void CommonOperationsWithoutAnIdentifier()
    {
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            Dictionary<string, Sample> samples = Samples(version);
            foreach (string[] row in Cases.Rows("operations_without_an_identifier"))
            {
                List<Line> all = samples[$"{row[0]} request"].Lines;
                List<Line> lines = all.Where(line => line.Field != "unique_identifier").ToList();
                Assert.Equal(all.Count - 1, lines.Count);
                var transport = new Keeps();
                using Client client = Client.Over(transport, version);
                var error = Assert.ThrowsAny<KmipException>(() => Call(client, Build(row[0], lines)));
                if (version == KmipVersion.V3_0)
                {
                    Assert.Equal(ErrorKind.InvalidRequest, error.Kind);
                    Assert.Contains("Unique Identifier", error.Message);
                    Assert.Empty(transport.Sent);
                }
                else
                {
                    // The server in memory has none of them.
                    Assert.Equal(ErrorKind.Server, error.Kind);
                    Item payload = transport.Sent[0].Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!;
                    Assert.Null(payload.Child(Tag.UniqueIdentifier));
                }
            }
        }
    }

    [Fact]
    public void CommonOperationsInJsonAndXml()
    {
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            Dictionary<string, Sample> samples = Samples(version);
            foreach (Encoding encoding in new[] { Encoding.Json, Encoding.Xml })
            {
                ClientOptions options = Options(version);
                options.Encoding = encoding;
                using Client client = Client.Connect(options);
                foreach (string operation in Operations(samples))
                {
                    object request = Build(operation, samples[$"{operation} request"].Lines);
                    Check(operation, samples[$"{operation} response"], Call(client, request));
                }
            }
        }
    }

    [Fact]
    public void CommonOperationsPolled()
    {
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            Dictionary<string, Sample> samples = Samples(version);
            using Client client = Client.Connect(Options(version));
            foreach (string operation in Operations(samples).Where(name => name != "Poll"))
            {
                PollResponse polled = client.Send(
                    new PollRequest { AsynchronousCorrelationValue = System.Text.Encoding.UTF8.GetBytes(operation) });
                Type type = typeof(Client).Assembly.GetType($"KmipKit.{operation}Response", throwOnError: true)!;
                MethodInfo read = type.GetMethod("FromPoll", [typeof(PollResponse), typeof(KmipVersion)])!;
                Check(operation, samples[$"{operation} response"], read.Invoke(null, [polled, version])!);
            }
        }
    }

    [Fact]
    public void CommonOperationsAsItems()
    {
        foreach (KmipVersion version in Enum.GetValues<KmipVersion>())
        {
            foreach ((string name, Sample sample) in Samples(version).Where(each => each.Value.Refused is null))
            {
                string[] words = name.Split(' ');
                bool request = words[1] == "request";
                Type type = typeof(Client).Assembly.GetType(
                    $"KmipKit.{words[0]}{(request ? "Request" : "Response")}", throwOnError: true)!;
                Item item = Item.Decode(Encoding.Ttlv, Convert.FromHexString(sample.Payload));
                MethodInfo from = type.GetMethod("FromItem", [typeof(Item), typeof(KmipVersion)])!;
                Assert.Equal(sample.Payload, Hex(Invoke(from, null!, item, version)));
                if (request)
                {
                    Assert.Equal(sample.Payload, Hex(Build(words[0], sample.Lines)));
                }

                string Hex(object made) => Convert.ToHexString(
                    ((Item)Invoke(made.GetType().GetMethod("ToItem", [typeof(KmipVersion)])!, made, version)).Encode(Encoding.Ttlv));
            }
        }
    }

    /// <summary>An argument of a shortcut: each array has a length of its own, by its place.</summary>
    private static object Argument(Type type, int place) => type.Name switch
    {
        "String" => $"id-{place}",
        "Id" => Id.Of($"id-{place}"),
        "UInt32" => (uint)Spec.Tag.CryptographicLength,
        "Int32" => 128 + place,
        "KeyPurpose" => KeyPurpose.Encrypt,
        "Byte[]" => new byte[3 + place],
        "OperationData" => OperationData.Of(new byte[3 + place]),
        "VendorAttributeName" => new VendorAttributeName("x.vendor", "tier"),
        "Item" => Item.Integer(Spec.Tag.CryptographicLength, place),
        _ => throw new InvalidOperationException($"no argument of the type {type}"),
    };

    private static (string, string) Made(object shortcut)
    {
        Type type = shortcut.GetType();
        string request = type.GetProperty("Request")!.GetValue(shortcut)!.ToString()!;
        try
        {
            return (request, (string)Invoke(type.GetMethod("Preview")!, shortcut));
        }
        catch (KmipException refused)
        {
            // Not all are an attribute, or a reason: some cannot be written, and that alike.
            return (request, refused.Message);
        }
    }

    /// <summary>What the client's make is in ShortcutsTest.</summary>
    [Fact]
    public void EveryShortcutOfTheAsynchronousPoolMakesTheRequestOfTheClient()
    {
        ClientOptions options = Options(KmipVersion.V2_1);
        using Client client = Client.Connect(options);
        using AsyncPool pool = AsyncPool.Open(options, 1);
        Item key = TypesTest.Build("SymmetricKey full").ToItem();
        int seen = 0;
        foreach (MethodInfo method in ShortcutsTest.WrittenByHand(typeof(AsyncPool)))
        {
            Type[] types = method.GetParameters().Select(each => each.ParameterType).ToArray();
            object[] arguments = method.Name == "Register" ? [key] : types.Select(Argument).ToArray();
            MethodInfo ofClient = typeof(Client).GetMethod(method.Name, types)!;
            Assert.Equal(Made(Invoke(ofClient, client, arguments)), Made(Invoke(method, pool, arguments)));
            seen++;
        }
        Assert.True(seen >= 50, $"{seen} shortcuts");
        // And that of the request itself, for those that ShortcutsTest has not.
        Item length = Item.Integer(Spec.Tag.CryptographicLength, 128);
        Assert.Equal(
            client.PreviewRequest(new CreateRequest { ObjectType = Spec.ObjectType.SecretData, Attributes = new Attributes() }),
            client.Create(Spec.ObjectType.SecretData).Preview());
        Assert.Equal(
            client.PreviewRequest(new SetAttributeRequest { UniqueIdentifier = "a-key", NewAttribute = length }),
            client.SetAttribute("a-key", length).Preview());
    }
}
