using ConectorVPN.Core;
using Xunit;

namespace ConectorVPN.Core.Tests;

/// <summary>
/// Testes do Credential Manager — só executam de verdade no Windows (não
/// há Credential Manager no macOS/Linux). Nas outras plataformas os testes
/// passam trivialmente (soft-skip) em vez de falhar, já que a API em si
/// não pode ser exercitada fora do Windows.
/// </summary>
public class CredentialStoreTests
{
    private static string UniqueProfile() => $"test-profile-{Guid.NewGuid()}";

    [Fact]
    public void RoundTrip()
    {
        if (!OperatingSystem.IsWindows()) return;

        var profile = UniqueProfile();
        try
        {
            Assert.Null(CredentialStore.Lookup(profile, "maria"));
            CredentialStore.Store(profile, "maria", "s3nh@\"esp\\ecial");
            Assert.Equal("s3nh@\"esp\\ecial", CredentialStore.Lookup(profile, "maria"));
        }
        finally
        {
            CredentialStore.Clear(profile, "maria");
        }
    }

    [Fact]
    public void UpdateOverwritesExisting()
    {
        if (!OperatingSystem.IsWindows()) return;

        var profile = UniqueProfile();
        try
        {
            CredentialStore.Store(profile, "maria", "primeira");
            CredentialStore.Store(profile, "maria", "segunda");
            Assert.Equal("segunda", CredentialStore.Lookup(profile, "maria"));
        }
        finally
        {
            CredentialStore.Clear(profile, "maria");
        }
    }

    [Fact]
    public void ClearIsIdempotent()
    {
        if (!OperatingSystem.IsWindows()) return;

        var profile = UniqueProfile();
        Assert.True(CredentialStore.Clear(profile, "maria"));
        Assert.True(CredentialStore.Clear(profile, "maria"));
    }
}
