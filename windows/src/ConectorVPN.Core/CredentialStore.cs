using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ConectorVPN.Core;

/// <summary>
/// Senha lembrada no Windows Credential Manager via P/Invoke direto a
/// advapi32.dll — sem dependência de pacote NuGet, mesmo espírito do
/// Security.framework no macOS (CredWrite/CredRead/CredDelete em vez de
/// SecItemAdd/SecItemCopyMatching/SecItemDelete).
///
/// As declarações compilam em qualquer plataforma (são só assinaturas
/// externas), mas a DLL só existe no Windows — nesta sessão de
/// desenvolvimento no macOS, este arquivo só foi validado por compilação,
/// nunca executado de verdade (não há Credential Manager para testar aqui).
/// </summary>
[SupportedOSPlatform("windows")]
public static class CredentialStore
{
    private const int CredTypeGeneric = 1;
    private const int CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string? Comment;
        public long LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref Credential credential, int flags);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, int type, int flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);

    private static string TargetName(string profile, string username) => $"ConectorVPN:{profile}:{username}";

    /// <summary>Grava (ou atualiza, se já existir) a senha para o par perfil+usuário.</summary>
    public static void Store(string profile, string username, string password)
    {
        var passwordBytes = Encoding.Unicode.GetBytes(password);
        var blob = Marshal.AllocHGlobal(Math.Max(passwordBytes.Length, 1));
        try
        {
            Marshal.Copy(passwordBytes, 0, blob, passwordBytes.Length);
            var credential = new Credential
            {
                Type = CredTypeGeneric,
                TargetName = TargetName(profile, username),
                Comment = "Conector VPN",
                CredentialBlobSize = passwordBytes.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
                UserName = username,
            };
            if (!CredWrite(ref credential, 0))
                throw new InvalidOperationException(
                    $"Falha ao gravar no Credential Manager (erro {Marshal.GetLastWin32Error()}).");
        }
        finally
        {
            Marshal.FreeHGlobal(blob);
        }
    }

    /// <summary>Devolve a senha salva, ou null se não houver nenhuma.</summary>
    public static string? Lookup(string profile, string username)
    {
        if (!CredRead(TargetName(profile, username), CredTypeGeneric, 0, out var ptr))
            return null;
        try
        {
            var credential = Marshal.PtrToStructure<Credential>(ptr);
            if (credential.CredentialBlobSize == 0 || credential.CredentialBlob == IntPtr.Zero) return null;
            var bytes = new byte[credential.CredentialBlobSize];
            Marshal.Copy(credential.CredentialBlob, bytes, 0, credential.CredentialBlobSize);
            return Encoding.Unicode.GetString(bytes);
        }
        finally
        {
            CredFree(ptr);
        }
    }

    /// <summary>Remove a senha salva. Devolve true se removeu ou se já não havia nada (idempotente).</summary>
    public static bool Clear(string profile, string username)
    {
        if (CredDelete(TargetName(profile, username), CredTypeGeneric, 0)) return true;
        return Marshal.GetLastWin32Error() == ErrorNotFound;
    }
}
