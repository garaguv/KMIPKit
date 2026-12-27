using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The answer of a <em>Poll</em>, read as the response of the operation polled.</summary>
public class PollTest
{
    static PollTest() => TestServer.EnsureLibraryLoaded();

    [Fact]
    public void TheAnswerIsTheResponseOfTheOperationPolled()
    {
        const uint vendor = 0x540001;
        byte[] message = [1, 2];
        var polled = new PollResponse(
            [Item.Text(Tag.UniqueIdentifier, "made-1"), Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey)],
            rawTtlv: message,
            extensions: [Item.Integer(vendor, 7)],
            unreadAttributes: [Item.Integer(Tag.State, 1)]);
        var created = CreateResponse.FromPoll(polled);
        Assert.Equal("made-1", created.UniqueIdentifier!.Text);
        Assert.Equal(vendor, Assert.Single(created.Extensions).Tag);
        Assert.Equal(Tag.State, Assert.Single(created.UnreadAttributes).Tag);
        Assert.Equal(message, created.RawTtlv);
        Assert.Null(created.RawJson);

        var other = Assert.ThrowsAny<KmipException>(() => DestroyResponse.FromPoll(polled));
        Assert.Equal(ErrorKind.InvalidArgument, other.Kind);
        Assert.Contains("Object Type", other.Message);

        // KMIP 3.0 writes an identifier in another way.
        Assert.Equal("made-1", CreateResponse.FromPoll(polled, KmipVersion.V2_1).UniqueIdentifier!.Text);
        other = Assert.ThrowsAny<KmipException>(() => CreateResponse.FromPoll(polled, KmipVersion.V3_0));
        Assert.Equal(ErrorKind.InvalidArgument, other.Kind);
    }
}
