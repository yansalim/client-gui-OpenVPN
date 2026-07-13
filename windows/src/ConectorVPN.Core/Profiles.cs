namespace ConectorVPN.Core;

/// <summary>
/// Inspeção e importação de perfis .ovpn (módulo puro, sem UI). Espelha
/// src/conector_vpn/vpn/profiles.py (Linux) e Profiles.swift (macOS).
/// </summary>
public static class ProfileDirectives
{
    /// <summary>
    /// Diretivas cujo argumento referencia um arquivo externo. Se alguma
    /// delas aparecer com argumento (fora de bloco inline &lt;tag&gt;...&lt;/tag&gt;),
    /// o perfil depende de arquivos vizinhos e NÃO deve ser copiado para
    /// longe deles.
    /// </summary>
    public static readonly IReadOnlySet<string> ExternalFile = new HashSet<string>
    {
        "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
        "pkcs12", "extra-certs", "dh", "crl-verify", "secret",
    };
}

public sealed record ExternalRef(string Directive, string Value);

public sealed class ProfileInfo
{
    public required string Path { get; set; }
    public required string Name { get; set; }
    public string RemoteHost { get; set; } = "";
    public string RemotePort { get; set; } = "";
    public bool HasAuthUserPass { get; set; }
    public string? AuthUserPassFile { get; set; }
    public bool HasStaticChallenge { get; set; }
    public List<ExternalRef> ExternalRefs { get; } = [];

    public bool SelfContained => ExternalRefs.Count == 0 && AuthUserPassFile is null;
}

public sealed record ImportResult(string StoredPath, ProfileInfo Info, bool Copied, IReadOnlyList<string> Warnings);

public static class ProfileImporter
{
    /// <summary>Separa diretiva e argumentos, respeitando aspas simples/duplas.</summary>
    public static List<string> SplitDirective(string line)
    {
        var tokens = new List<string>();
        var current = new System.Text.StringBuilder();
        char? quote = null;

        foreach (var ch in line)
        {
            if (quote is { } q)
            {
                if (ch == q) quote = null;
                else current.Append(ch);
            }
            else if (ch is '\'' or '"')
            {
                quote = ch;
            }
            else if (ch is ' ' or '\t')
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }
        if (current.Length > 0) tokens.Add(current.ToString());
        return tokens;
    }

    private static string? BlockOpenTag(string line)
    {
        if (!line.StartsWith('<') || line.StartsWith("</") || !line.EndsWith('>')) return null;
        var tag = line[1..^1];
        if (tag.Length == 0 || !tag.All(c => char.IsLetterOrDigit(c) || c == '-')) return null;
        return tag;
    }

    private static bool IsBlockClose(string line, string tag) => line == $"</{tag}>";

    public static ProfileInfo InspectOvpn(string path)
    {
        var info = new ProfileInfo { Path = System.IO.Path.GetFullPath(path), Name = System.IO.Path.GetFileName(path) };
        string? inBlock = null;

        foreach (var rawLine in File.ReadLines(path))
        {
            var line = rawLine.Trim();
            if (line.Length == 0) continue;

            if (inBlock is not null)
            {
                if (IsBlockClose(line, inBlock)) inBlock = null;
                continue;
            }

            var openTag = BlockOpenTag(line);
            if (openTag is not null)
            {
                inBlock = openTag;
                continue;
            }

            if (line.StartsWith('#') || line.StartsWith(';')) continue;

            var tokens = SplitDirective(line);
            if (tokens.Count == 0) continue;
            var directive = tokens[0].ToLowerInvariant();
            var args = tokens.Skip(1).ToList();

            switch (directive)
            {
                case "remote":
                    if (args.Count > 0 && info.RemoteHost.Length == 0)
                    {
                        info.RemoteHost = args[0];
                        if (args.Count > 1) info.RemotePort = args[1];
                    }
                    break;
                case "auth-user-pass":
                    info.HasAuthUserPass = true;
                    if (args.Count > 0) info.AuthUserPassFile = args[0];
                    break;
                case "static-challenge":
                    info.HasStaticChallenge = true;
                    break;
                default:
                    if (ProfileDirectives.ExternalFile.Contains(directive) && args.Count > 0)
                    {
                        var first = args[0].ToLowerInvariant();
                        if (first != "inline" && first != "[inline]")
                            info.ExternalRefs.Add(new ExternalRef(directive, args[0]));
                    }
                    break;
            }
        }

        return info;
    }

    public static List<string> BuildWarnings(ProfileInfo info)
    {
        var warnings = new List<string>();
        if (!info.HasAuthUserPass)
        {
            warnings.Add(
                "Este perfil não pede usuário/senha (sem 'auth-user-pass'); " +
                "os campos abaixo podem ser ignorados pelo OpenVPN.");
        }
        if (info.AuthUserPassFile is { } credFile)
        {
            warnings.Add(
                $"O perfil aponta para um arquivo de credenciais próprio " +
                $"('auth-user-pass {credFile}'); ele terá precedência sobre os campos da janela.");
        }
        if (info.ExternalRefs.Count > 0)
        {
            var refs = string.Join(", ", info.ExternalRefs.Select(r => r.Directive).Distinct().OrderBy(d => d));
            warnings.Add(
                $"O perfil referencia arquivos externos ({refs}). Ele será usado no local original " +
                "— não mova nem apague esses arquivos.");
        }
        return warnings;
    }

    /// <summary>Escolhe um destino livre; devolve null se um arquivo idêntico já existe.</summary>
    private static string? UniqueDestination(string dir, string name, string source)
    {
        var ext = System.IO.Path.GetExtension(name);
        var baseName = System.IO.Path.GetFileNameWithoutExtension(name);
        var candidate = System.IO.Path.Combine(dir, name);
        var counter = 1;

        while (File.Exists(candidate))
        {
            if (FilesAreEqual(candidate, source)) return null; // já importado, reutiliza
            candidate = System.IO.Path.Combine(dir, $"{baseName}-{counter}{ext}");
            counter++;
        }
        return candidate;
    }

    private static bool FilesAreEqual(string pathA, string pathB) =>
        File.ReadAllBytes(pathA).AsSpan().SequenceEqual(File.ReadAllBytes(pathB));

    /// <summary>
    /// Importa um perfil escolhido pelo usuário. Perfis autocontidos (tudo
    /// inline) são copiados para destDir, assim o app continua funcionando
    /// se o arquivo original for movido/apagado. Perfis com referências
    /// externas ficam no local original.
    /// </summary>
    public static ImportResult ImportProfile(string path, string destDir)
    {
        var info = InspectOvpn(path);
        var warnings = BuildWarnings(info);

        if (!info.SelfContained)
            return new ImportResult(info.Path, info, false, warnings);

        Directory.CreateDirectory(destDir);

        var destination = UniqueDestination(destDir, info.Name, path);
        if (destination is null)
        {
            var existing = System.IO.Path.Combine(destDir, info.Name);
            var stored = InspectOvpn(existing);
            return new ImportResult(existing, stored, true, BuildWarnings(stored));
        }

        File.Copy(path, destination, overwrite: false);
        var storedInfo = InspectOvpn(destination);
        return new ImportResult(destination, storedInfo, true, warnings);
    }
}
