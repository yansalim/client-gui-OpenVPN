using System.Diagnostics;
using System.Text;
using System.Text.Json;
using ConectorVPN.Core;
using Xunit;

namespace ConectorVPN.Core.Tests;

/// <summary>
/// Coletor thread-safe de eventos do VpnManager, com espera por predicado e
/// timeout — equivalente ao EventCollector usado em VPNManagerTests.swift.
/// </summary>
internal sealed class EventCollector
{
    private readonly object _lock = new();
    private readonly List<ManagerEvent> _events = [];
    private readonly SemaphoreSlim _signal = new(0);

    public void Append(ManagerEvent ev)
    {
        lock (_lock) _events.Add(ev);
        _signal.Release();
    }

    public T? WaitFor<T>(Func<T, bool> predicate, TimeSpan timeout) where T : ManagerEvent
    {
        var deadline = DateTime.UtcNow + timeout;
        var checkedCount = 0;
        while (true)
        {
            List<ManagerEvent> snapshot;
            lock (_lock) snapshot = [.. _events];
            while (checkedCount < snapshot.Count)
            {
                var ev = snapshot[checkedCount++];
                if (ev is T typed && predicate(typed)) return typed;
            }
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero) return null;
            _signal.Wait(remaining < TimeSpan.FromMilliseconds(200) ? remaining : TimeSpan.FromMilliseconds(200));
        }
    }
}

/// <summary>
/// Sobe tests/fake_mgmt_server.py (reaproveitado tal como está das versões
/// Linux/macOS) como o "OpenVPN falso" para cada cenário, plugado no
/// VpnManager via spawnOverride — valida que o cliente .NET fala o
/// protocolo corretamente sem precisar de OpenVPN real nem elevação.
/// </summary>
internal sealed class Harness : IDisposable
{
    public readonly VpnManager Manager;
    public readonly EventCollector Collector = new();
    public readonly string ProfilePath;
    private readonly string _transcriptPath;
    private readonly string _tmpRoot;

    public Harness(string scenario)
    {
        _tmpRoot = Directory.CreateTempSubdirectory("cvpn-h-").FullName;

        var profile = Path.Combine(_tmpRoot, "perfil.ovpn");
        File.WriteAllText(profile, "client\nremote vpn.example.com 1194\nauth-user-pass\n");
        ProfilePath = profile;

        _transcriptPath = Path.Combine(_tmpRoot, "transcript.jsonl");

        // Caminho curto de propósito: o diretório temporário padrão do
        // sistema (TMPDIR) pode ser longo demais para o limite de
        // sun_path de um socket unix — mesmo cuidado já necessário na
        // versão Swift.
        var shortSuffix = Guid.NewGuid().ToString("N")[..8];
        var runtimeDir = Path.Combine(Path.GetTempPath().Length > 20 ? "/tmp" : Path.GetTempPath(), $"cvpn-t-{shortSuffix}");
        var fakeServerPath = LocateFakeServer();

        Manager = new VpnManager(
            eventsCb: Collector.Append,
            runtimeDir: runtimeDir,
            spawnOverride: (socketPath, _) =>
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "python3",
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add(fakeServerPath);
                psi.ArgumentList.Add("--socket");
                psi.ArgumentList.Add(socketPath);
                psi.ArgumentList.Add("--scenario");
                psi.ArgumentList.Add(scenario);
                psi.ArgumentList.Add("--transcript");
                psi.ArgumentList.Add(_transcriptPath);
                return Process.Start(psi)!;
            });
    }

    private static string LocateFakeServer()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "tests", "fake_mgmt_server.py")))
            dir = dir.Parent;
        if (dir is null)
            throw new FileNotFoundException("Não encontrei tests/fake_mgmt_server.py subindo a partir de " + AppContext.BaseDirectory);
        return Path.Combine(dir.FullName, "tests", "fake_mgmt_server.py");
    }

    /// <summary>Comandos enviados ao servidor falso (linha "in" do transcript JSONL).</summary>
    public List<string> CommandsSent()
    {
        var result = new List<string>();
        if (!File.Exists(_transcriptPath)) return result;
        foreach (var line in File.ReadAllLines(_transcriptPath))
        {
            if (line.Length == 0) continue;
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.GetProperty("dir").GetString() == "in")
                result.Add(root.GetProperty("line").GetString()!);
        }
        return result;
    }

    public void Dispose()
    {
        try { Directory.Delete(_tmpRoot, recursive: true); } catch { }
    }
}

public class VpnManagerIntegrationTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    [Fact]
    public void StaticChallengeFullFlow()
    {
        using var h = new Harness("sc_happy");
        h.Manager.Connect(h.ProfilePath, "maria", "s3nh@\"esp\\ecial");

        var otp = h.Collector.WaitFor<NeedOtpManagerEvent>(_ => true, Timeout);
        Assert.NotNull(otp);
        Assert.Equal(OtpKind.StaticChallenge, otp!.Payload.Kind);
        Assert.True(otp.Payload.Echo);
        Assert.Contains("autenticador", otp.Payload.Text);

        h.Manager.SubmitOtp("111222");

        var connected = h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Connected, Timeout);
        Assert.NotNull(connected);
        Assert.Equal("10.8.0.2", connected!.Payload.TunIp);

        Assert.NotNull(h.Collector.WaitFor<TrafficManagerEvent>(e => e.Payload.Rx == 12345, Timeout));

        h.Manager.Disconnect();
        var exited = h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout);
        Assert.NotNull(exited);
        Assert.True(exited!.Payload.Clean);
        Assert.False(h.Manager.IsActive);

        var passwordCmds = h.CommandsSent().Where(c => c.StartsWith("password \"Auth\"")).ToList();
        Assert.Single(passwordCmds);
        var expected = ManagementCommands.Scrv1Password("s3nh@\"esp\\ecial", "111222");
        Assert.Contains(expected, passwordCmds[0]);
    }

    [Fact]
    public void DynamicChallengeFullFlow()
    {
        using var h = new Harness("crv1");
        h.Manager.Connect(h.ProfilePath, "maria", "senha1");

        var otp = h.Collector.WaitFor<NeedOtpManagerEvent>(_ => true, Timeout);
        Assert.NotNull(otp);
        Assert.Equal(OtpKind.Dynamic, otp!.Payload.Kind);
        Assert.Contains("token", otp.Payload.Text);

        h.Manager.SubmitOtp("222333");
        Assert.NotNull(h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Connected, Timeout));

        h.Manager.Disconnect();
        Assert.NotNull(h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout));

        var commands = h.CommandsSent();
        var passwordCmds = commands.Where(c => c.StartsWith("password \"Auth\"")).ToList();
        var usernameCmds = commands.Where(c => c.StartsWith("username \"Auth\"")).ToList();
        Assert.Equal(2, passwordCmds.Count);
        Assert.Contains("\"senha1\"", passwordCmds[0]);
        Assert.Contains("\"CRV1::xyzSTATE123==::222333\"", passwordCmds[1]);
        Assert.Contains("\"user-from-server\"", usernameCmds[1]);
    }

    [Fact]
    public void PlainAuthFailure()
    {
        using var h = new Harness("auth_fail");
        h.Manager.Connect(h.ProfilePath, "maria", "errada");

        var failed = h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Failed, Timeout);
        Assert.NotNull(failed);
        Assert.Contains("Senha incorreta", failed!.Payload.Detail);

        var exited = h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout);
        Assert.NotNull(exited);
        Assert.False(exited!.Payload.Clean);
        Assert.Contains("Senha incorreta", exited.Payload.Message);
    }

    [Fact]
    public void PrivateKeyPassphraseFlow()
    {
        using var h = new Harness("private_key");
        h.Manager.Connect(h.ProfilePath, "maria", "senha1");

        Assert.NotNull(h.Collector.WaitFor<NeedPassphraseManagerEvent>(_ => true, Timeout));
        h.Manager.SubmitPassphrase("chave-secreta");

        Assert.NotNull(h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Connected, Timeout));
        h.Manager.Disconnect();
        Assert.NotNull(h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout));

        var pkCmds = h.CommandsSent().Where(c => c.StartsWith("password \"Private Key\"")).ToList();
        Assert.Equal(["password \"Private Key\" \"chave-secreta\""], pkCmds);
    }

    [Fact]
    public void CrTextFlow()
    {
        using var h = new Harness("cr_text");
        h.Manager.Connect(h.ProfilePath, "maria", "senha1");

        var otp = h.Collector.WaitFor<NeedOtpManagerEvent>(_ => true, Timeout);
        Assert.NotNull(otp);
        Assert.Equal(OtpKind.CrText, otp!.Payload.Kind);

        h.Manager.SubmitOtp("999888");
        Assert.NotNull(h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Connected, Timeout));
        h.Manager.Disconnect();
        Assert.NotNull(h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout));

        var crCmds = h.CommandsSent().Where(c => c.StartsWith("cr-response")).ToList();
        Assert.Equal(["cr-response " + Convert.ToBase64String(Encoding.UTF8.GetBytes("999888"))], crCmds);
    }

    [Fact]
    public void UnexpectedDropReportsFailure()
    {
        using var h = new Harness("drop");
        h.Manager.Connect(h.ProfilePath, "maria", "senha1");

        Assert.NotNull(h.Collector.WaitFor<StateChangedManagerEvent>(e => e.Payload.State == ConnectionState.Connected, Timeout));
        var exited = h.Collector.WaitFor<ExitedManagerEvent>(_ => true, Timeout);
        Assert.NotNull(exited);
        Assert.False(exited!.Payload.Clean);
        Assert.Contains("inesperadamente", exited.Payload.Message);
        Assert.False(h.Manager.IsActive);
    }
}
