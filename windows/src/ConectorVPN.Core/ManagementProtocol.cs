using System.Text;
using System.Text.RegularExpressions;

namespace ConectorVPN.Core;

/// <summary>
/// Parser e construtores do protocolo da interface de gerenciamento do OpenVPN.
///
/// Módulo puro (sem Avalonia, sem I/O): recebe linhas de texto e devolve
/// eventos tipados; monta os comandos de resposta com o escaping exigido
/// pelo parser de comandos do OpenVPN. Espelha, campo a campo,
/// src/conector_vpn/vpn/protocol.py (Linux) e ManagementProtocol.swift (macOS).
/// </summary>
public sealed class CredentialException(string message) : Exception(message);

// ---------------------------------------------------------------------------
// Construtores de comandos (GUI -> OpenVPN)
// ---------------------------------------------------------------------------

public static class ManagementCommands
{
    /// <summary>Rejeita CR/LF/NUL — o protocolo é baseado em linhas.</summary>
    public static string ValidateCredential(string value)
    {
        if (value.Contains('\r') || value.Contains('\n') || value.Contains('\0'))
            throw new CredentialException("Usuário, senha e token não podem conter quebras de linha.");
        return value;
    }

    /// <summary>
    /// Escapa um argumento conforme o parser de comandos do OpenVPN: dentro
    /// de aspas duplas, só barra invertida e a própria aspa dupla são
    /// especiais. A ordem importa — barra invertida primeiro, depois aspas.
    /// </summary>
    public static string EscapeArg(string value)
    {
        var escaped = value.Replace("\\", "\\\\").Replace("\"", "\\\"");
        return $"\"{escaped}\"";
    }

    private static string Base64Of(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    public static string CmdUsername(string kind, string username) =>
        $"username {EscapeArg(kind)} {EscapeArg(ValidateCredential(username))}";

    public static string CmdPassword(string kind, string secret) =>
        $"password {EscapeArg(kind)} {EscapeArg(ValidateCredential(secret))}";

    /// <summary>Senha no formato de resposta a desafio estático (static-challenge).</summary>
    public static string Scrv1Password(string password, string otp) =>
        $"SCRV1:{Base64Of(password)}:{Base64Of(otp)}";

    /// <summary>
    /// Senha no formato de resposta a desafio dinâmico (CRV1). O state_id é
    /// opaco: volta exatamente como veio do servidor.
    /// </summary>
    public static string Crv1Password(string stateId, string otp)
    {
        ValidateCredential(otp);
        return $"CRV1::{stateId}::{otp}";
    }

    /// <summary>Resposta a um desafio CR_TEXT (AUTH_PENDING, OpenVPN 2.5+).</summary>
    public static string CmdCrResponse(string response) => $"cr-response {Base64Of(response)}";

    /// <summary>Versão de um comando segura para log (sem credenciais).</summary>
    public static string ScrubCommand(string command)
    {
        foreach (var prefix in new[] { "username ", "password ", "cr-response " })
        {
            if (!command.StartsWith(prefix, StringComparison.Ordinal)) continue;
            var parts = command.Split(' ', 3);
            return parts.Length >= 3 ? $"{parts[0]} {parts[1]} ***" : $"{parts[0]} ***";
        }
        return command;
    }
}

// ---------------------------------------------------------------------------
// Eventos (OpenVPN -> GUI)
// ---------------------------------------------------------------------------

public sealed record StaticChallenge(bool Echo, string Text);

public sealed record DynamicChallenge(IReadOnlySet<string> Flags, string StateId, string Username, string Text)
{
    public bool ResponseRequired => Flags.Contains("R");
    public bool Echo => Flags.Contains("E");
}

public abstract record ManagementEvent;

public sealed record Hold(int Seconds) : ManagementEvent;
public sealed record NeedCredentials(string Kind, StaticChallenge? Static) : ManagementEvent;
public sealed record NeedPassphrase(string Kind) : ManagementEvent;
public sealed record VerificationFailed(string Kind, string? Reason, DynamicChallenge? Dynamic) : ManagementEvent;
public sealed record AuthTokenPushed : ManagementEvent;

public sealed record StateChange(
    string Timestamp, string Name, string Description, string TunIp, string RemoteIp, IReadOnlyList<string> Extra
) : ManagementEvent;

public sealed record LogLine(string Timestamp, string Flags, string Text) : ManagementEvent;
public sealed record ByteCount(long Rx, long Tx) : ManagementEvent;

public sealed record CrTextChallenge(IReadOnlySet<string> Flags, string Text) : ManagementEvent
{
    public bool Echo => Flags.Contains("E");
}

public sealed record Info(string Text) : ManagementEvent;
public sealed record Fatal(string Text) : ManagementEvent;
public sealed record ReplySuccess(string Text) : ManagementEvent;
public sealed record ReplyError(string Text) : ManagementEvent;
public sealed record ReplyEnd : ManagementEvent;

/// <summary>Linha intermediária de uma resposta multilinha (histórico etc.).</summary>
public sealed record ReplyBody(string Text) : ManagementEvent;

public sealed record Unknown(string Raw) : ManagementEvent;

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

public static partial class ManagementProtocolParser
{
    [GeneratedRegex(@"^>PASSWORD:Need '([^']+)' username/password(?: SC:(\d+),(.*))?$")]
    private static partial Regex NeedUserPassRegex();

    [GeneratedRegex(@"^>PASSWORD:Need '([^']+)' password$")]
    private static partial Regex NeedPasswordRegex();

    [GeneratedRegex(@"^>PASSWORD:Verification Failed: '([^']+)'(?: \['(.*)'\])?$")]
    private static partial Regex VerificationFailedRegex();

    [GeneratedRegex(@"^CRV1:([^:]*):([^:]*):([^:]*):(.*)$", RegexOptions.Singleline)]
    private static partial Regex Crv1Regex();

    private static string[] PadTo(string[] parts, int length)
    {
        if (parts.Length >= length) return parts;
        var result = new string[length];
        Array.Copy(parts, result, parts.Length);
        for (var i = parts.Length; i < length; i++) result[i] = "";
        return result;
    }

    private static IReadOnlySet<string> ParseFlags(string raw) =>
        raw.Split(',').Where(f => f.Length > 0).ToHashSet();

    /// <summary>
    /// Extrai os dígitos no final da linha (equivalente ao grupo opcional
    /// final do regex ^&gt;HOLD:.*?(\d+)?$ do lado Python/Swift: como o
    /// ".*?" é preguiçoso e o grupo de dígitos é opcional, o efeito líquido
    /// é "captura os dígitos finais da linha, se houver").
    /// </summary>
    private static int ParseHoldSeconds(string line)
    {
        var digits = new string(line.Reverse().TakeWhile(char.IsDigit).Reverse().ToArray());
        return digits.Length == 0 ? 0 : int.Parse(digits);
    }

    private static StateChange ParseStateLine(string payload)
    {
        var raw = payload.Split(',');
        var padded = PadTo(raw, 5);
        var extra = raw.Length > 5 ? raw[5..] : [];
        return new StateChange(padded[0], padded[1], padded[2], padded[3], padded[4], extra);
    }

    private static DynamicChallenge? ParseCrv1(string reason)
    {
        var m = Crv1Regex().Match(reason);
        if (!m.Success) return null;

        var flags = ParseFlags(m.Groups[1].Value);
        var stateId = m.Groups[2].Value;
        var username = "";
        try
        {
            var bytes = Convert.FromBase64String(m.Groups[3].Value);
            username = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch
        {
            // base64/UTF-8 inválidos -> username "" (mesmo comportamento do Python/Swift)
        }
        return new DynamicChallenge(flags, stateId, username, m.Groups[4].Value);
    }

    private static ManagementEvent ParsePasswordLine(string line)
    {
        var m = NeedUserPassRegex().Match(line);
        if (m.Success)
        {
            var kind = m.Groups[1].Value;
            StaticChallenge? staticChallenge = null;
            if (m.Groups[2].Success)
            {
                var echo = (int.Parse(m.Groups[2].Value) & 1) != 0;
                staticChallenge = new StaticChallenge(echo, m.Groups[3].Value);
            }
            return new NeedCredentials(kind, staticChallenge);
        }

        m = NeedPasswordRegex().Match(line);
        if (m.Success) return new NeedPassphrase(m.Groups[1].Value);

        m = VerificationFailedRegex().Match(line);
        if (m.Success)
        {
            string? reason = m.Groups[2].Success ? m.Groups[2].Value : null;
            var dynamic = !string.IsNullOrEmpty(reason) ? ParseCrv1(reason) : null;
            return new VerificationFailed(m.Groups[1].Value, reason, dynamic);
        }

        if (line.StartsWith(">PASSWORD:Auth-Token:", StringComparison.Ordinal))
            return new AuthTokenPushed();

        return new Unknown(line);
    }

    /// <summary>Converte uma linha (sem terminador) num evento tipado.</summary>
    public static ManagementEvent ParseLine(string line)
    {
        if (line.StartsWith(">PASSWORD:", StringComparison.Ordinal))
            return ParsePasswordLine(line);

        if (line.StartsWith(">HOLD:", StringComparison.Ordinal))
            return new Hold(ParseHoldSeconds(line));

        if (line.StartsWith(">STATE:", StringComparison.Ordinal))
            return ParseStateLine(line[">STATE:".Length..]);

        if (line.StartsWith(">LOG:", StringComparison.Ordinal))
        {
            var parts = PadTo(line[">LOG:".Length..].Split(',', 3), 3);
            return new LogLine(parts[0], parts[1], parts[2]);
        }

        if (line.StartsWith(">BYTECOUNT:", StringComparison.Ordinal))
        {
            var parts = line[">BYTECOUNT:".Length..].Split(',');
            if (parts.Length >= 2 && long.TryParse(parts[0], out var rx) && long.TryParse(parts[1], out var tx))
                return new ByteCount(rx, tx);
            return new Unknown(line);
        }

        if (line.StartsWith(">INFOMSG:CR_TEXT:", StringComparison.Ordinal))
        {
            var payload = line[">INFOMSG:CR_TEXT:".Length..];
            var parts = payload.Split(':', 2);
            var flags = ParseFlags(parts.Length > 0 ? parts[0] : "");
            var text = parts.Length > 1 ? parts[1] : "";
            return new CrTextChallenge(flags, text);
        }

        if (line.StartsWith(">INFO:", StringComparison.Ordinal))
            return new Info(line[">INFO:".Length..]);

        if (line.StartsWith(">FATAL:", StringComparison.Ordinal))
            return new Fatal(line[">FATAL:".Length..]);

        if (line.StartsWith(">", StringComparison.Ordinal))
            return new Unknown(line);

        // Linhas sem ">" são respostas a comandos.
        if (line.StartsWith("SUCCESS:", StringComparison.Ordinal))
            return new ReplySuccess(line["SUCCESS:".Length..].Trim());
        if (line.StartsWith("ERROR:", StringComparison.Ordinal))
            return new ReplyError(line["ERROR:".Length..].Trim());
        if (line == "END")
            return new ReplyEnd();
        return new ReplyBody(line);
    }
}
