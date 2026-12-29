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
    public void APackageWithoutTheLibrariesSaysSo()
    {
        var problems = new List<string>();
        Assert.Equal(0, Library.LoadInside("kmipkit_nothing", "bundled", problems));
        Assert.Contains("a package built without the libraries", Assert.Single(problems));
    }
}
