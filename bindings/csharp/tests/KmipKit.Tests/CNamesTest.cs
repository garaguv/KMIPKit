#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The texts of the library name what C# has, not what C has.</summary>
public sealed class CNamesTest
{
    [Theory]
    [InlineData("kmip_locate", "Client.Locate")]
    [InlineData("kmip_client_version", "Client.Version")]
    [InlineData("kmip_async_create", "AsyncPool.CreateAsync")]
    [InlineData("kmip_options", "ClientOptions")]
    [InlineData("kmip_options.timeout_ms", "ClientOptions.Timeout")]
    [InlineData("kmip_options.ca_pem", "ClientOptions.CaPem")]
    [InlineData("kmip_call.mask_names", "Call.MaskNames")]
    [InlineData("kmip_call.keep_unread_answer", "Call.WithKeepUnreadAnswer()")]
    [InlineData("kmip_listener_options.naming", "ListenerOptions.Naming")]
    [InlineData("kmip_listener_close", "Listener.Dispose()")]
    [InlineData("kmip_transport.close", "ITransport.Dispose()")]
    [InlineData("kmip_event.hint", "Event.Hint")]
    [InlineData("kmip_probe_lost.why", "ProbeLost.Why")]
    [InlineData("kmip_error", "KmipException")]
    [InlineData("kmip_error_status", "KmipException.Kind")]
    [InlineData("kmip_abi_version", "Kmip.AbiVersion")]
    [InlineData("KMIP_UNREADABLE_ATTRIBUTES_KEEP", "UnreadableAttributes.Keep")]
    [InlineData("KMIP_QUERY_FUNCTION_QUERY_OPERATIONS", "QueryFunction.QueryOperations")]
    [InlineData("kmip_string_free", null)]
    public void TheTableIsGeneratedFromTheHeader(string c, string? expected) => Assert.Equal(expected, CNames.Of(c));

    [Theory]
    [InlineData("`kmip_locate` finds objects by name; see `kmip_client_version`.",
        "`Client.Locate` finds objects by name; see `Client.Version`.")]
    // A name at the end of a sentence.
    [InlineData("set kmip_options.timeout_ms.", "set ClientOptions.Timeout.")]
    // A setting of the options alone, and a field of every response.
    [InlineData("`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`: in the response's `unread_attributes`",
        "`ClientOptions.UnreadableAttributes = UnreadableAttributes.Keep`: in the response's `Response.UnreadAttributes`")]
    [InlineData("`maximum_items` and `offset_items`", "`LocateRequest.MaximumItems` and `LocateRequest.OffsetItems`")]
    [InlineData("`certificate_file` and `key_file` of `kmip_options`",
        "`ClientOptions.CertificateFile` and `ClientOptions.KeyFile`")]
    // A setting of the connection or of a call, and a server profile.
    [InlineData("`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call` writes",
        "`ClientOptions.MaskNames = MaskNames.Number` or `Call.MaskNames = MaskNames.Number` writes")]
    [InlineData("`keep_unread_answer` in `kmip_options` or `kmip_call` keeps",
        "`ClientOptions.KeepUnreadAnswer` or `Call.WithKeepUnreadAnswer()` keeps")]
    [InlineData("`profile_product` and `profile_version` of `kmip_options` sets it: `\"Cosmian KMS\"` and `\"5.30.0\"`.",
        "`ClientOptions.Profile = Profile.Find(product, version)` sets it: `Profile.Find(\"Cosmian KMS\", \"5.30.0\")`.")]
    // What has no C# name, and prose, stay as they are.
    [InlineData("`kmip_string_free` frees it, as unique_identifier says",
        "`kmip_string_free` frees it, as unique_identifier says")]
    // Any constant of a group; KMIP_DATA_ is of two types, and without the * the prefix is no name.
    [InlineData("not one of KMIP_ENCODING_*", "not one of Encoding.*")]
    [InlineData("not one of KMIP_VERSION_*", "not one of KmipVersion.*")]
    [InlineData("not one of KMIP_TLS_*", "not one of TlsVersion.*")]
    [InlineData("not one of KMIP_ASYNCHRONOUS_INDICATOR_*", "not one of AsynchronousIndicator.*")]
    [InlineData("not one of KMIP_DATA_*", "not one of KMIP_DATA_*")]
    [InlineData("KMIP_ENCODING_ alone", "KMIP_ENCODING_ alone")]
    public void TextsAreTranslated(string c, string expected) => Assert.Equal(expected, CNames.Translate(c));

    [Fact]
    public void ATextLongerThanAnyOfTheLibraryStaysAsItIs()
    {
        string longest = "kmip_locate".PadRight(CNames.Longest);
        Assert.Equal("Client.Locate", CNames.Translate(longest)!.TrimEnd());
        Assert.Equal(longest + " ", CNames.Translate(longest + " "));
        string argument = "object_type: " + new string('x', CNames.Longest);
        Assert.Equal(argument, CNames.Argument(argument));
    }

    [Theory]
    [InlineData("object_type: is required", "ObjectType: is required")]
    [InlineData("key_wrapping_specification: unique_identifier: has no text",
        "KeyWrappingSpecification: UniqueIdentifier: has no text")]
    [InlineData("ca_file: not UTF-8", "ClientOptions.CaFile: not UTF-8")]
    [InlineData("host is required", "host is required")]
    [InlineData("KMIPKit: object_type: is required", "KMIPKit: ObjectType: is required")]
    [InlineData("kmip_locate: x", "Client.Locate: x")]
    public void AMissingFieldIsNamedByItsProperty(string c, string expected) => Assert.Equal(expected, CNames.Argument(c));

    private sealed class NothingIsSent : ITransport
    {
        public byte[] Exchange(byte[] request) => throw new InvalidOperationException("nothing is sent");
    }

    [Fact]
    public void ErrorsNameCSharp()
    {
        TestServer.EnsureLibraryLoaded();
        using var client = Client.Over(new NothingIsSent(), KmipVersion.V2_1);
        var missing = Assert.Throws<KmipLibraryException>(() => client.Create(new CreateRequest()));
        Assert.Equal("KMIPKit: ObjectType: is required", missing.Message);
        var notIn = Assert.Throws<KmipLibraryException>(
            () => client.ValidateRequest(new GetRequest().WithUniqueIdentifier(Id.Name("a-name"))));
        Assert.True(notIn.IsNotInVersion);
        Assert.Contains("`Client.Version`", notIn.Hint);
    }

    private static readonly Regex Code = new("`([^`]*)`");
    private static readonly Regex Snake = new(@"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b");
    private static readonly Regex Member = new(@"\b([A-Z][A-Za-z0-9]*)\.([A-Za-z_][A-Za-z0-9_]*)");

    /// <summary>
    /// Every hint the library gives, as C writes it (kept by the tests of the C library): nothing of C is
    /// left, and every <c>Class.Member</c> it names is public.
    /// </summary>
    [Fact]
    public void EveryHintNamesOnlyCSharp()
    {
        string file = Path.Combine(TestServer.RepositoryRoot(), "crates", "kmipkit-ffi", "tests", "hints.txt");
        var hints = File.ReadAllLines(file).Where(line => line.Trim().Length > 0 && line[0] != '#').ToList();
        Assert.True(hints.Count >= 30, $"{hints.Count} hints");
        Assert.Empty(hints.SelectMany(hint => Leaks(CNames.Translate(hint)!)));
    }

    [Fact]
    public void EveryNameOfTheTableIsPublic()
    {
        using var table = typeof(CNames).Assembly.GetManifestResourceStream("KmipKit.c-names.txt")!;
        var names = new StreamReader(table).ReadToEnd().Split('\n')
            .Where(line => line.Length > 0 && line[0] != '#').Select(line => line.Split('\t')[1]).ToList();
        Assert.True(names.Count > 1000, $"{names.Count} names");
        Assert.Empty(names.SelectMany(name => Leaks($"`{name}`")));
    }

    [Fact]
    public void TheCheckFindsWhatIsNotCSharp()
    {
        Assert.NotEmpty(Leaks("`mask_names = MaskNames.Number`"));
        Assert.NotEmpty(Leaks("`Client.NoSuchMethod`"));
        Assert.NotEmpty(Leaks("`kmip_locate`"));
        Assert.Empty(Leaks("`Client.Locate`, `UnreadableAttributes.Keep`, `Profile.Find(\"Cosmian KMS\", \"5.30.0\")`"));
    }

    /// <summary>What a text names that this assembly does not have.</summary>
    private static List<string> Leaks(string text)
    {
        var found = new[] { "kmip_", "KMIP_", "::" }.Where(text.Contains).Select(bad => $"{bad} in: {text}").ToList();
        foreach (Match code in Code.Matches(text))
        {
            string inside = Regex.Replace(code.Groups[1].Value, "\"[^\"]*\"", "");
            found.AddRange(Snake.Matches(inside).Select(snake => $"`{snake.Value}` in: {text}"));
            found.AddRange(Member.Matches(inside)
                .Where(member => !Exists(member.Groups[1].Value, member.Groups[2].Value))
                .Select(member => $"{member.Value} in: {text}"));
        }
        return found;
    }

    private static bool Exists(string type, string member) => typeof(Client).Assembly.GetExportedTypes()
        .Where(one => one.Name == type)
        .SelectMany(one => one.GetInterfaces().Append(one))
        .Any(one => one.GetMember(member).Length > 0);

    /// <summary>What is made to translate a text grows as the text does, up to the longest one.</summary>
    [Fact]
    public void ALongTextIsTranslatedInItsMeasure()
    {
        const string name = "KMIP_TAG_DATA ";
        string text = string.Concat(Enumerable.Repeat(name, CNames.Longest / name.Length));
        CNames.Translate(name);
        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.StartsWith("Tag.Data Tag.Data ", CNames.Translate(text));
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1_000_000);
    }
}
