using ConectorVPN.Core;
using Xunit;

namespace ConectorVPN.Core.Tests;

public class InspectTests : IDisposable
{
    private readonly string _tmpDir = Directory.CreateTempSubdirectory("cvpn-profiles-").FullName;

    private const string InlineProfile = """
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        auth-user-pass
        static-challenge "Digite o token" 1
        # ca comentado.crt
        <ca>
        -----BEGIN CERTIFICATE-----
        ca fake.crt
        key dentro-do-bloco.key
        -----END CERTIFICATE-----
        </ca>
        <tls-auth>
        conteudo
        </tls-auth>
        """;

    private const string ExternalProfile = """
        client
        remote 10.0.0.1
        ca ca.crt
        cert cliente.crt
        key cliente.key
        auth-user-pass
        """;

    private const string NoAuthProfile = """
        client
        remote vpn.example.com 443 tcp
        <ca>
        x
        </ca>
        """;

    private const string CredFileProfile = """
        client
        remote vpn.example.com
        auth-user-pass /etc/openvpn/creds.txt
        <ca>
        x
        </ca>
        """;

    private string Write(string content, string name = "cliente.ovpn")
    {
        var path = Path.Combine(_tmpDir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void InlineProfileParsing()
    {
        var info = ProfileImporter.InspectOvpn(Write(InlineProfile));
        Assert.Equal("vpn.example.com", info.RemoteHost);
        Assert.Equal("1194", info.RemotePort);
        Assert.True(info.HasAuthUserPass);
        Assert.Null(info.AuthUserPassFile);
        Assert.True(info.HasStaticChallenge);
        Assert.Empty(info.ExternalRefs);
        Assert.True(info.SelfContained);
    }

    [Fact]
    public void BlockContentIsIgnored()
    {
        var info = ProfileImporter.InspectOvpn(Write(InlineProfile));
        Assert.Empty(info.ExternalRefs);
    }

    [Fact]
    public void ExternalRefs()
    {
        var info = ProfileImporter.InspectOvpn(Write(ExternalProfile));
        var directives = info.ExternalRefs.Select(r => r.Directive).ToHashSet();
        Assert.Equal(new HashSet<string> { "ca", "cert", "key" }, directives);
        Assert.False(info.SelfContained);
    }

    [Fact]
    public void NoAuthUserPass()
    {
        var info = ProfileImporter.InspectOvpn(Write(NoAuthProfile));
        Assert.False(info.HasAuthUserPass);
        Assert.Contains(ProfileImporter.BuildWarnings(info), w => w.Contains("auth-user-pass"));
    }

    [Fact]
    public void CredFileWarning()
    {
        var info = ProfileImporter.InspectOvpn(Write(CredFileProfile));
        Assert.Equal("/etc/openvpn/creds.txt", info.AuthUserPassFile);
        Assert.False(info.SelfContained);
        Assert.Contains(ProfileImporter.BuildWarnings(info), w => w.Contains("precedência"));
    }

    public void Dispose() => Directory.Delete(_tmpDir, recursive: true);
}

public class ImportTests : IDisposable
{
    private readonly string _srcDir = Directory.CreateTempSubdirectory("cvpn-src-").FullName;
    private readonly string _destDir;

    public ImportTests()
    {
        _destDir = Path.Combine(Directory.CreateTempSubdirectory("cvpn-dest-").FullName, "profiles");
    }

    private const string InlineProfile = """
        client
        dev tun
        remote vpn.example.com 1194
        auth-user-pass
        <ca>
        x
        </ca>
        """;

    private const string ExternalProfile = """
        client
        remote 10.0.0.1
        ca ca.crt
        auth-user-pass
        """;

    private string Write(string dir, string content, string name = "cliente.ovpn")
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void ImportCopiesSelfContained()
    {
        var result = ProfileImporter.ImportProfile(Write(_srcDir, InlineProfile), _destDir);
        Assert.True(result.Copied);
        Assert.StartsWith(_destDir, result.StoredPath);
        Assert.True(File.Exists(result.StoredPath));
    }

    [Fact]
    public void ImportSameFileReuses()
    {
        var path = Write(_srcDir, InlineProfile);
        var first = ProfileImporter.ImportProfile(path, _destDir);
        var second = ProfileImporter.ImportProfile(path, _destDir);
        Assert.Equal(first.StoredPath, second.StoredPath);
        Assert.Single(Directory.GetFiles(_destDir));
    }

    [Fact]
    public void ImportNameCollisionDifferentContent()
    {
        var first = ProfileImporter.ImportProfile(Write(_srcDir, InlineProfile), _destDir);

        var otherSrcDir = Directory.CreateTempSubdirectory("cvpn-src2-").FullName;
        var otherContent = InlineProfile.Replace("1194", "443");
        var second = ProfileImporter.ImportProfile(Write(otherSrcDir, otherContent), _destDir);

        Assert.NotEqual(first.StoredPath, second.StoredPath);
        Assert.Equal(2, Directory.GetFiles(_destDir).Length);
    }

    [Fact]
    public void ImportExternalStaysInPlace()
    {
        var path = Write(_srcDir, ExternalProfile);
        var result = ProfileImporter.ImportProfile(path, _destDir);
        Assert.False(result.Copied);
        Assert.Equal(Path.GetFullPath(path), result.StoredPath);
        Assert.False(Directory.Exists(_destDir));
        Assert.Contains(result.Warnings, w => w.Contains("arquivos externos"));
    }

    public void Dispose()
    {
        Directory.Delete(_srcDir, recursive: true);
        var destRoot = Path.GetDirectoryName(_destDir)!;
        if (Directory.Exists(destRoot)) Directory.Delete(destRoot, recursive: true);
    }
}
