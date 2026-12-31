#nullable enable

using System;
using System.Collections.Generic;
using Xunit;

namespace KmipKit.Tests;

/// <summary>Which library the package's own is: on Linux the system's OpenSSL first.</summary>
public class NativeLibrariesTest
{
    [Fact]
    public void LinuxTriesTheSystemsOpenSslFirst()
    {
        Assert.Equal(new[] { "system", "bundled" }, Library.Flavours(null, linux: true));
        Assert.Equal(new[] { "bundled" }, Library.Flavours("bundled", linux: true));
        Assert.Equal(new[] { "system" }, Library.Flavours("system", linux: true));
        Assert.Equal(new[] { "bundled" }, Library.Flavours(null, linux: false));
        var error = Assert.Throws<InvalidOperationException>(() => Library.Flavours("system", linux: false));
        Assert.Contains("KMIPKIT_LIBRARY", error.Message);
    }

    [Fact]
    public void TheFlavourIsSystemOrBundled()
    {
        Assert.Equal("bundled", Library.ForcedOpenSsl("bundled"));
        Assert.Equal("system", Library.ForcedOpenSsl("system"));
        var error = Assert.Throws<InvalidOperationException>(() => Library.ForcedOpenSsl("vendored"));
        Assert.Equal(
            "the environment variable KMIPKIT_OPENSSL is \"vendored\": it must be system or bundled "
            + "(docs/configuration.md)",
            error.Message);
    }

    [Fact]
    public void TheEnvironmentDoesNotChooseTheLibraryOfAProgramWithMoreRights()
    {
        Assert.NotNull(Library.Variable("PATH"));
        Assert.NotNull(Library.Variable("PATH", privileged: false));
        Assert.Null(Library.Variable("PATH", privileged: true));
    }

    [Fact]
    public void TheFileOfTheAbiIsLookedForFirst()
    {
        string[] expected = OperatingSystem.IsWindows() ? ["kmipkit_c.dll"]
            : OperatingSystem.IsMacOS() ? ["/usr/local/lib/libkmipkit_c.7.dylib", "/usr/local/lib/libkmipkit_c.dylib"]
            : ["libkmipkit_c.so.7", "libkmipkit_c.so"];
        Assert.Equal(expected, Library.Installed("kmipkit_c", 7, privileged: false));
    }

    [Theory]
    [InlineData(0x41EDu, 0u, true)] // drwxr-xr-x
    [InlineData(0x41EDu, 501u, false)]
    [InlineData(0x41FDu, 0u, false)] // drwxrwxr-x
    [InlineData(0x41EFu, 0u, false)] // drwxr-xrwx
    [InlineData(0x81EDu, 0u, false)] // a file
    public void AFolderOfRootAloneIsTold(uint mode, uint owner, bool expected) =>
        Assert.Equal(expected, Library.OfRootAlone(mode, owner));

    [Fact]
    public void OnMacosAProgramWithMoreRightsLoadsOnlyFromAFolderOfRoot()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return;
        }
        Assert.True(Library.Trusted("/usr"));
        Assert.False(Library.Trusted("/tmp"));
        Assert.False(Library.Trusted("/nowhere"));
        Assert.Equal(
            Library.Trusted("/usr/local/lib") ? 2 : 0,
            Library.Installed("kmipkit_c", 7, privileged: true).Count);
    }

    [Fact]
    public void APackageWithoutTheLibrariesSaysSo()
    {
        var problems = new List<string>();
        Assert.Equal(0, Library.LoadInside("kmipkit_nothing", "bundled", problems));
        Assert.Contains("a package built without the libraries", Assert.Single(problems));
    }
}
