using ConectorVPN.Core;
using Xunit;

namespace ConectorVPN.Core.Tests;

public class ConfigTests : IDisposable
{
    private readonly string _tmpDir = Directory.CreateTempSubdirectory("cvpn-config-").FullName;

    private string TempConfigPath() => Path.Combine(_tmpDir, Guid.NewGuid().ToString(), "config.json");

    [Fact]
    public void LoadMissingReturnsDefaults()
    {
        var cfg = ConfigStore.Load(TempConfigPath());
        Assert.Equal("", cfg.ProfilePath);
        Assert.Equal("", cfg.Username);
        Assert.False(cfg.RememberPassword);
    }

    [Fact]
    public void RoundTrip()
    {
        var path = TempConfigPath();
        var cfg = new AppConfig
        {
            ProfilePath = "/x/y.ovpn",
            ProfileName = "y.ovpn",
            Username = "maria",
            RememberPassword = true,
        };
        ConfigStore.Save(cfg, path);
        var loaded = ConfigStore.Load(path);
        Assert.Equal(cfg.ProfilePath, loaded.ProfilePath);
        Assert.Equal(cfg.ProfileName, loaded.ProfileName);
        Assert.Equal(cfg.Username, loaded.Username);
        Assert.Equal(cfg.RememberPassword, loaded.RememberPassword);
    }

    [Fact]
    public void CorruptFileTolerated()
    {
        var path = TempConfigPath();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "isto não é um json válido {{{");
        var cfg = ConfigStore.Load(path);
        Assert.Equal("", cfg.Username);
    }

    [Fact]
    public void SpecialCharsInValues()
    {
        var path = TempConfigPath();
        var cfg = new AppConfig { ProfileName = "a b.ovpn", Username = "user%com=estranho" };
        ConfigStore.Save(cfg, path);
        Assert.Equal("user%com=estranho", ConfigStore.Load(path).Username);
    }

    [Fact]
    public void OverwriteExistingFile()
    {
        var path = TempConfigPath();
        ConfigStore.Save(new AppConfig { Username = "primeiro" }, path);
        ConfigStore.Save(new AppConfig { Username = "segundo" }, path);
        Assert.Equal("segundo", ConfigStore.Load(path).Username);
    }

    public void Dispose() => Directory.Delete(_tmpDir, recursive: true);
}
