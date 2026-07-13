using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using ConectorVPN.Core;

namespace ConectorVPN.App;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.MainWindow = new MainWindow { DataContext = BuildAppModel() };
        }

        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>
    /// Modo de desenvolvimento (--simulado, mesma ideia das versões
    /// Linux/macOS): pluga tests/fake_mgmt_server.py no lugar do OpenVPN
    /// real, permitindo clicar o fluxo completo (2FA, conectado,
    /// desconectar) sem elevação nem VPN. Cenário via CONECTOR_VPN_CENARIO.
    /// </summary>
    private static AppModel BuildAppModel()
    {
        var args = Environment.GetCommandLineArgs();
        if (!args.Contains("--simulado")) return new AppModel();

        var fakeServerPath = LocateFakeServer();
        if (fakeServerPath is null) return new AppModel();

        var scenario = Environment.GetEnvironmentVariable("CONECTOR_VPN_CENARIO") ?? "simulado";

        VpnManager.SpawnOverride spawn = (socketPath, _) =>
        {
            var psi = new ProcessStartInfo { FileName = "python3", UseShellExecute = false };
            psi.ArgumentList.Add(fakeServerPath);
            psi.ArgumentList.Add("--socket");
            psi.ArgumentList.Add(socketPath);
            psi.ArgumentList.Add("--scenario");
            psi.ArgumentList.Add(scenario);
            return Process.Start(psi)!;
        };
        return new AppModel(spawn);
    }

    private static string? LocateFakeServer()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "fake_mgmt_server.py");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        return null;
    }
}
