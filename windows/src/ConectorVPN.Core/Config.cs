using System.Text.Json;
using System.Text.Json.Serialization;

namespace ConectorVPN.Core;

/// <summary>
/// Persistência de configuração (módulo puro, sem UI). Equivalente
/// funcional de config.py (Linux) e Config.swift (macOS), usando JSON no
/// local idiomático do Windows (%APPDATA%\ConectorVPN\) em vez de
/// configparser+XDG ou Application Support.
/// </summary>
public sealed class AppConfig
{
    public string ProfilePath { get; set; } = "";
    public string ProfileName { get; set; } = "";
    public string Username { get; set; } = "";
    public bool RememberPassword { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(AppConfig))]
internal partial class AppConfigJsonContext : JsonSerializerContext;

public static class ConfigStore
{
    public static string ConfigDir()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(baseDir))
            baseDir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "Roaming");
        return System.IO.Path.Combine(baseDir, "ConectorVPN");
    }

    public static string ConfigPath() => System.IO.Path.Combine(ConfigDir(), "config.json");

    public static string ProfilesDir() => System.IO.Path.Combine(ConfigDir(), "Profiles");

    /// <summary>
    /// Carrega a configuração salva. Devolve valores padrão se o arquivo
    /// não existir ou estiver corrompido — nunca lança.
    /// </summary>
    public static AppConfig Load(string? path = null)
    {
        path ??= ConfigPath();
        try
        {
            if (!File.Exists(path)) return new AppConfig();
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize(json, AppConfigJsonContext.Default.AppConfig) ?? new AppConfig();
        }
        catch
        {
            return new AppConfig();
        }
    }

    /// <summary>Salva via arquivo temporário + rename atômico.</summary>
    public static void Save(AppConfig config, string? path = null)
    {
        path ??= ConfigPath();
        var dir = System.IO.Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);

        var tmp = path + ".tmp";
        var json = JsonSerializer.Serialize(config, AppConfigJsonContext.Default.AppConfig);
        File.WriteAllText(tmp, json);
        File.Move(tmp, path, overwrite: true);
    }
}
