using System.ComponentModel;
using System.Diagnostics;

namespace ConectorVPN.Core;

/// <summary>
/// Funções de descoberta do OpenVPN e de elevação de privilégio via UAC —
/// o equivalente no Windows ao pkexec (Linux) / osascript (macOS).
///
/// Diferente do macOS (onde "do shell script ... with administrator
/// privileges" reintroduz uma camada de shell exigindo escaping manual), o
/// Windows não precisa de nada disso: ProcessStartInfo.ArgumentList monta a
/// linha de comando corretamente por conta própria, mesmo com
/// UseShellExecute=true — não há string de shell intermediária para
/// escapar. E a negação do UAC chega como uma exceção clara e imediata em
/// Process.Start() (Win32Exception, código 1223 = ERROR_CANCELLED), não
/// como um código de saída ambíguo que precisa ser adivinhado depois.
/// </summary>
public static class OpenVpnLocator
{
    private static readonly string[] CommonPaths =
    [
        @"C:\Program Files\OpenVPN\bin\openvpn.exe",
        @"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe",
    ];

    /// <summary>Procura o OpenVPN nos locais de instalação padrão. Nunca instala nada sozinho.</summary>
    public static string? FindOpenVpn() => CommonPaths.FirstOrDefault(File.Exists);

    /// <summary>
    /// Caminho padrão a usar mesmo sem confirmar que o binário existe agora
    /// (a checagem de existência real acontece em FindOpenVpn / na conexão).
    /// </summary>
    public static string DefaultOpenVpnPath() => FindOpenVpn() ?? CommonPaths[0];
}

public static class OpenVpnArguments
{
    public static List<string> Build(string profilePath, string socketPath) =>
    [
        "--config", Path.GetFullPath(profilePath),
        "--management", socketPath, "unix",
        "--management-client",
        "--management-query-passwords",
        "--management-hold",
        "--auth-retry", "interact",
        "--verb", "3",
    ];
}

public enum ElevationOutcome
{
    Started,
    Cancelled,
    Failed,
}

public sealed record ElevatedLaunchResult(Process? Process, ElevationOutcome Outcome, string? ErrorMessage);

public static class ElevatedProcessLauncher
{
    private const int ErrorCancelled = 1223;

    public static ElevatedLaunchResult Start(string openVpnPath, IReadOnlyList<string> arguments, string workingDirectory)
    {
        var psi = new ProcessStartInfo
        {
            FileName = openVpnPath,
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = workingDirectory,
            WindowStyle = ProcessWindowStyle.Hidden,
        };
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        try
        {
            var process = Process.Start(psi);
            return new ElevatedLaunchResult(process, ElevationOutcome.Started, null);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return new ElevatedLaunchResult(null, ElevationOutcome.Cancelled, "Autorização cancelada (UAC).");
        }
        catch (Win32Exception ex)
        {
            return new ElevatedLaunchResult(null, ElevationOutcome.Failed, $"Falha ao iniciar o OpenVPN: {ex.Message}");
        }
    }
}
