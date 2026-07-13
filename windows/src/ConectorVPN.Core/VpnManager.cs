using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace ConectorVPN.Core;

/// <summary>
/// Orquestra o processo OpenVPN e o canal de gerenciamento (módulo puro,
/// sem Avalonia). Espelha src/conector_vpn/vpn/manager.py (Linux) e
/// VPNManager.swift (macOS).
///
/// Topologia: a GUI escuta num socket unix e o OpenVPN (rodando elevado via
/// UAC) conecta nela com --management-client. Se a GUI morrer, o OpenVPN
/// recebe SIGTERM sozinho — nunca sobra processo elevado órfão. Esse
/// invariante não depende de qual processo é "pai" do OpenVPN (pkexec no
/// Linux, osascript no macOS, ShellExecute/runas aqui), só de o OpenVPN
/// perder a conexão do socket de gerenciamento.
/// </summary>
public enum ConnectionState
{
    Disconnected,
    Authorizing,
    Connecting,
    WaitingTwoFactor,
    Connected,
    Disconnecting,
    Failed,
}

public enum OtpKind { StaticChallenge, Dynamic, CrText }

public sealed record StateChangedEvent(ConnectionState State, string Detail, string TunIp);
public sealed record NeedOtpEvent(string Text, bool Echo, OtpKind Kind);
public sealed record NeedPassphraseEvent(string Prompt);
public sealed record NeedGenericCredentialsEvent(string Kind);
public sealed record LogEvent(string Line);
public sealed record TrafficEvent(long Rx, long Tx);
public sealed record ExitedEvent(bool Clean, string Message);

public abstract record ManagerEvent;
public sealed record StateChangedManagerEvent(StateChangedEvent Payload) : ManagerEvent;
public sealed record NeedOtpManagerEvent(NeedOtpEvent Payload) : ManagerEvent;
public sealed record NeedPassphraseManagerEvent(NeedPassphraseEvent Payload) : ManagerEvent;
public sealed record NeedGenericCredentialsManagerEvent(NeedGenericCredentialsEvent Payload) : ManagerEvent;
public sealed record LogManagerEvent(LogEvent Payload) : ManagerEvent;
public sealed record TrafficManagerEvent(TrafficEvent Payload) : ManagerEvent;
public sealed record ExitedManagerEvent(ExitedEvent Payload) : ManagerEvent;

public sealed class VpnManagerException(string message) : Exception(message);

public sealed class VpnManager
{
    public delegate Process SpawnOverride(string socketPath, string profilePath);

    private const int MaxChallengeRounds = 3;
    private static readonly TimeSpan DisconnectGrace = TimeSpan.FromSeconds(5);

    private static readonly IReadOnlyDictionary<string, string> StateDetailsPt = new Dictionary<string, string>
    {
        ["RESOLVE"] = "Resolvendo endereço do servidor…",
        ["TCP_CONNECT"] = "Conectando ao servidor…",
        ["WAIT"] = "Aguardando resposta do servidor…",
        ["AUTH"] = "Autenticando…",
        ["GET_CONFIG"] = "Recebendo configuração…",
        ["ASSIGN_IP"] = "Configurando endereço…",
        ["ADD_ROUTES"] = "Configurando rotas…",
        ["AUTH_PENDING"] = "Aguardando autenticação adicional…",
    };

    private readonly Action<ManagerEvent> _eventsCb;
    private readonly string _openVpnPath;
    private readonly string? _runtimeDir;
    private readonly SpawnOverride? _spawnOverride;

    private readonly object _lock = new();
    private readonly object _sendLock = new();

    private Process? _process;
    private Socket? _listener;
    private Socket? _connection;
    private string _socketPath = "";
    private volatile bool _stop;
    private CancellationTokenSource? _disconnectCts;

    private ConnectionState _state = ConnectionState.Disconnected;
    private string _username = "";
    private string _password = "";
    private string _passphraseKind = "Private Key";
    private StaticChallenge? _pendingStatic;
    private CrTextChallenge? _pendingCrText;
    private DynamicChallenge? _dynamicChallenge;
    private string? _dynamicOtp;
    private bool _authQueryOpen;
    private int _challengeRounds;
    private bool _aborting;
    private bool _userDisconnect;
    private string _failureMessage = "";
    private string _lastFatal = "";

    public VpnManager(
        Action<ManagerEvent> eventsCb,
        string? openVpnPath = null,
        string? runtimeDir = null,
        SpawnOverride? spawnOverride = null)
    {
        _eventsCb = eventsCb;
        _openVpnPath = openVpnPath ?? OpenVpnLocator.DefaultOpenVpnPath();
        _runtimeDir = runtimeDir;
        _spawnOverride = spawnOverride;
    }

    // ------------------------------ API pública ------------------------------

    public ConnectionState CurrentState
    {
        get { lock (_lock) return _state; }
    }

    public bool IsActive
    {
        get { lock (_lock) return IsActiveLocked(); }
    }

    public void Connect(string profilePath, string username, string password)
    {
        ManagementCommands.ValidateCredential(username);
        ManagementCommands.ValidateCredential(password);

        Process proc;
        lock (_lock)
        {
            if (IsActiveLocked())
                throw new VpnManagerException("Já existe uma conexão em andamento.");
            if (_spawnOverride is null && !File.Exists(_openVpnPath))
                throw new VpnManagerException($"OpenVPN não encontrado em {_openVpnPath}. Instale o OpenVPN oficial.");

            ResetLocked();
            _username = username;
            _password = password;

            _socketPath = PrepareSocketPath();
            _listener = MakeUnixListener(_socketPath);

            if (_spawnOverride is not null)
            {
                proc = _spawnOverride(_socketPath, profilePath);
            }
            else
            {
                var args = OpenVpnArguments.Build(profilePath, _socketPath);
                var workDir = Path.GetDirectoryName(Path.GetFullPath(profilePath)) ?? "";
                var result = ElevatedProcessLauncher.Start(_openVpnPath, args, workDir);
                if (result.Outcome != ElevationOutcome.Started || result.Process is null)
                {
                    _listener.Close();
                    _listener = null;
                    _failureMessage = result.ErrorMessage ?? "Falha ao iniciar o OpenVPN.";
                    var message = _failureMessage;
                    Task.Run(() =>
                    {
                        SetState(ConnectionState.Failed, message);
                        Emit(new ExitedManagerEvent(new ExitedEvent(false, message)));
                    });
                    return;
                }
                proc = result.Process;
            }
            _process = proc;
        }

        SetState(ConnectionState.Authorizing, "Aguardando autorização do sistema…");
        new Thread(AcceptLoop) { IsBackground = true }.Start();
        new Thread(WaitLoop) { IsBackground = true }.Start();
    }

    public void Disconnect()
    {
        bool hasChannel;
        lock (_lock)
        {
            if (!IsActiveLocked()) return;
            _userDisconnect = true;
            hasChannel = _connection is not null;
        }

        SetState(ConnectionState.Disconnecting, "Encerrando conexão…");
        if (hasChannel) Send("signal SIGTERM");

        var cts = new CancellationTokenSource();
        lock (_lock) _disconnectCts = cts;
        Task.Delay(DisconnectGrace, cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) ForceClose();
        }, TaskScheduler.Default);
    }

    public void SubmitOtp(string otp)
    {
        ManagementCommands.ValidateCredential(otp);
        lock (_lock)
        {
            if (_pendingStatic is not null)
            {
                var pw = ManagementCommands.Scrv1Password(_password, otp);
                var user = _username;
                _pendingStatic = null;
                Monitor.Exit(_lock);
                try { AnswerAuth(user, pw); } finally { Monitor.Enter(_lock); }
            }
            else if (_dynamicChallenge is not null)
            {
                _dynamicOtp = otp;
                var queryOpen = _authQueryOpen;
                Monitor.Exit(_lock);
                try { if (queryOpen) AnswerDynamic(); } finally { Monitor.Enter(_lock); }
            }
            else if (_pendingCrText is not null)
            {
                _pendingCrText = null;
                Monitor.Exit(_lock);
                try
                {
                    Send(ManagementCommands.CmdCrResponse(otp));
                    SetState(ConnectionState.Connecting, "Autenticando…");
                }
                finally { Monitor.Enter(_lock); }
            }
        }
    }

    public void SubmitPassphrase(string passphrase)
    {
        string kind;
        lock (_lock) kind = _passphraseKind;
        Send(ManagementCommands.CmdPassword(kind, passphrase));
        SetState(ConnectionState.Connecting, "Autenticando…");
    }

    public void SubmitGenericCredentials(string kind, string username, string password)
    {
        Send(ManagementCommands.CmdUsername(kind, username));
        Send(ManagementCommands.CmdPassword(kind, password));
    }

    public void Cancel2Fa()
    {
        lock (_lock)
        {
            _aborting = true;
            if (_failureMessage.Length == 0) _failureMessage = "Conexão cancelada.";
            _pendingStatic = null;
            _pendingCrText = null;
            _dynamicChallenge = null;
        }
        Send("signal SIGTERM");
    }

    // ------------------------------ internos ------------------------------

    private bool IsActiveLocked() => _process is { HasExited: false };

    private void ResetLocked()
    {
        _stop = false;
        _connection = null;
        _pendingStatic = null;
        _pendingCrText = null;
        _dynamicChallenge = null;
        _dynamicOtp = null;
        _authQueryOpen = false;
        _challengeRounds = 0;
        _aborting = false;
        _userDisconnect = false;
        _failureMessage = "";
        _lastFatal = "";
    }

    private string PrepareSocketPath()
    {
        var directory = _runtimeDir ?? Path.Combine(Path.GetTempPath(), "conector-vpn");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "mgmt.sock");
        if (File.Exists(path)) File.Delete(path);
        return path;
    }

    private static Socket MakeUnixListener(string path)
    {
        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(1);
        return listener;
    }

    private void Emit(ManagerEvent ev) => _eventsCb(ev);

    private void SetState(ConnectionState newState, string detail = "", string tunIp = "")
    {
        lock (_lock) _state = newState;
        Emit(new StateChangedManagerEvent(new StateChangedEvent(newState, detail, tunIp)));
    }

    private void Send(string command)
    {
        lock (_sendLock)
        {
            Socket? conn;
            lock (_lock) conn = _connection;
            if (conn is null) return;
            try
            {
                conn.Send(Encoding.UTF8.GetBytes(command + "\n"));
            }
            catch (SocketException)
            {
                // conexão já fechada — comando é descartado silenciosamente
            }
        }
    }

    private void AcceptLoop()
    {
        while (true)
        {
            Socket? listener;
            lock (_lock)
            {
                if (_stop || !IsActiveLocked()) return;
                listener = _listener;
            }
            if (listener is null) return;

            bool readable;
            try
            {
                readable = listener.Poll(500_000, SelectMode.SelectRead); // 500ms, igual ao settimeout(0.5) do Python
            }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { return; }
            if (!readable) continue;

            Socket conn;
            try { conn = listener.Accept(); }
            catch (SocketException) { continue; }
            catch (ObjectDisposedException) { return; }

            lock (_lock) _connection = conn;

            new Thread(() => ReaderLoop(conn)) { IsBackground = true }.Start();
            Send("state on");
            Send("log on");
            Send("bytecount 2");
            return;
        }
    }

    private void ReaderLoop(Socket conn)
    {
        var buffer = new List<byte>();
        var chunk = new byte[4096];
        try
        {
            while (true)
            {
                int n;
                try { n = conn.Receive(chunk); }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
                if (n <= 0) break;

                buffer.AddRange(chunk[..n]);
                int newlineIndex;
                while ((newlineIndex = buffer.IndexOf((byte)'\n')) >= 0)
                {
                    var lineBytes = buffer.GetRange(0, newlineIndex).ToArray();
                    buffer.RemoveRange(0, newlineIndex + 1);
                    var line = Encoding.UTF8.GetString(lineBytes).TrimEnd('\r');
                    if (line.Length == 0) continue;
                    try { HandleEvent(ManagementProtocolParser.ParseLine(line)); }
                    catch (Exception ex) { Emit(new LogManagerEvent(new LogEvent($"Erro ao processar '{line}': {ex.Message}"))); }
                }
            }
        }
        catch
        {
            // thread de leitura nunca deve derrubar o processo
        }
    }

    private void HandleEvent(ManagementEvent ev)
    {
        switch (ev)
        {
            case Hold:
                bool shouldAbort;
                lock (_lock) shouldAbort = _aborting || _userDisconnect;
                Send(shouldAbort ? "signal SIGTERM" : "hold release");
                break;

            case NeedCredentials nc:
                OnNeedCredentials(nc.Kind, nc.Static);
                break;

            case NeedPassphrase np:
                lock (_lock) _passphraseKind = np.Kind;
                SetState(ConnectionState.WaitingTwoFactor, "Aguardando senha da chave privada…");
                Emit(new NeedPassphraseManagerEvent(new NeedPassphraseEvent($"Digite a senha da chave privada ({np.Kind}).")));
                break;

            case VerificationFailed vf:
                OnVerificationFailed(vf.Kind, vf.Reason, vf.Dynamic);
                break;

            case StateChange sc:
                OnStateChange(sc);
                break;

            case LogLine ll:
                if (ll.Flags.Contains('F')) lock (_lock) _lastFatal = ll.Text;
                Emit(new LogManagerEvent(new LogEvent(ll.Text)));
                break;

            case Fatal f:
                lock (_lock) _lastFatal = f.Text;
                Emit(new LogManagerEvent(new LogEvent("FATAL: " + f.Text)));
                break;

            case ByteCount bc:
                Emit(new TrafficManagerEvent(new TrafficEvent(bc.Rx, bc.Tx)));
                break;

            case CrTextChallenge ct:
                if (ct.Flags.Contains("R"))
                {
                    lock (_lock) _pendingCrText = ct;
                    SetState(ConnectionState.WaitingTwoFactor, "Aguardando código 2FA…");
                    Emit(new NeedOtpManagerEvent(new NeedOtpEvent(ct.Text, ct.Echo, OtpKind.CrText)));
                }
                else
                {
                    Emit(new LogManagerEvent(new LogEvent(ct.Text)));
                }
                break;

            case ReplyError re:
                Emit(new LogManagerEvent(new LogEvent("O OpenVPN recusou um comando: " + re.Text)));
                break;

            case ReplyBody rb:
                Emit(new LogManagerEvent(new LogEvent(rb.Text)));
                break;

            case Unknown u:
                Emit(new LogManagerEvent(new LogEvent(u.Raw)));
                break;

            // AuthTokenPushed, Info, ReplySuccess, ReplyEnd: silenciosos.
        }
    }

    private void OnNeedCredentials(string kind, StaticChallenge? staticChallenge)
    {
        if (kind != "Auth")
        {
            Emit(new NeedGenericCredentialsManagerEvent(new NeedGenericCredentialsEvent(kind)));
            return;
        }

        string user, pass;
        lock (_lock)
        {
            _authQueryOpen = true;
            if (_dynamicChallenge is not null)
            {
                var otp = _dynamicOtp;
                if (otp is not null)
                {
                    Monitor.Exit(_lock);
                    try { AnswerDynamic(); } finally { Monitor.Enter(_lock); }
                }
                return;
            }
            if (staticChallenge is not null)
            {
                _pendingStatic = staticChallenge;
                Monitor.Exit(_lock);
                try
                {
                    SetState(ConnectionState.WaitingTwoFactor, "Aguardando código 2FA…");
                    Emit(new NeedOtpManagerEvent(new NeedOtpEvent(staticChallenge.Text, staticChallenge.Echo, OtpKind.StaticChallenge)));
                }
                finally { Monitor.Enter(_lock); }
                return;
            }
            user = _username;
            pass = _password;
        }
        AnswerAuth(user, pass);
    }

    private void OnVerificationFailed(string kind, string? reason, DynamicChallenge? dynamic)
    {
        lock (_lock)
        {
            if (_aborting || _userDisconnect) return;

            if (dynamic is not null)
            {
                _challengeRounds++;
                if (_challengeRounds > MaxChallengeRounds)
                {
                    Monitor.Exit(_lock);
                    try { Fail("Muitas tentativas de 2FA. Conexão abortada."); } finally { Monitor.Enter(_lock); }
                    return;
                }
                _dynamicChallenge = dynamic;
                _dynamicOtp = null;
                Monitor.Exit(_lock);
                try
                {
                    SetState(ConnectionState.WaitingTwoFactor, "Aguardando código 2FA…");
                    Emit(new NeedOtpManagerEvent(new NeedOtpEvent(dynamic.Text, dynamic.Echo, OtpKind.Dynamic)));
                }
                finally { Monitor.Enter(_lock); }
                return;
            }
        }
        var message = !string.IsNullOrEmpty(reason) ? reason : "Usuário, senha ou código 2FA incorretos.";
        Fail(message);
    }

    private void OnStateChange(StateChange sc)
    {
        switch (sc.Name)
        {
            case "CONNECTED":
                if (sc.Description == "SUCCESS")
                {
                    lock (_lock) _challengeRounds = 0;
                    SetState(ConnectionState.Connected, "Conectado", sc.TunIp);
                }
                else
                {
                    Fail($"Falha ao concluir a conexão ({(sc.Description.Length == 0 ? "erro" : sc.Description)}).");
                }
                break;
            case "RECONNECTING":
                SetState(ConnectionState.Connecting, sc.Description.Length == 0 ? "Reconectando…" : $"Reconectando… ({sc.Description})");
                break;
            case "EXITING":
                bool userDisconnect;
                lock (_lock) userDisconnect = _userDisconnect;
                if (userDisconnect) SetState(ConnectionState.Disconnecting, "Encerrando conexão…");
                break;
            default:
                if (StateDetailsPt.TryGetValue(sc.Name, out var detail))
                {
                    ConnectionState cur;
                    lock (_lock) cur = _state;
                    if (cur != ConnectionState.WaitingTwoFactor && cur != ConnectionState.Failed)
                        SetState(ConnectionState.Connecting, detail);
                }
                break;
        }
    }

    private void AnswerAuth(string username, string passwordField)
    {
        Send(ManagementCommands.CmdUsername("Auth", username));
        Send(ManagementCommands.CmdPassword("Auth", passwordField));
        lock (_lock) _authQueryOpen = false;
        SetState(ConnectionState.Connecting, "Autenticando…");
    }

    private void AnswerDynamic()
    {
        DynamicChallenge? challenge;
        string? otp;
        string fallbackUser;
        lock (_lock)
        {
            challenge = _dynamicChallenge;
            otp = _dynamicOtp;
            if (challenge is null || otp is null) return;
            _dynamicChallenge = null;
            _dynamicOtp = null;
            fallbackUser = _username;
        }
        var user = challenge.Username.Length == 0 ? fallbackUser : challenge.Username;
        var passwordField = ManagementCommands.Crv1Password(challenge.StateId, otp);
        AnswerAuth(user, passwordField);
    }

    private void Fail(string message)
    {
        lock (_lock)
        {
            _aborting = true;
            if (_failureMessage.Length == 0) _failureMessage = message;
        }
        SetState(ConnectionState.Failed, message);
        Send("signal SIGTERM");
    }

    private void CloseChannel()
    {
        Socket? conn, listener;
        lock (_lock)
        {
            conn = _connection;
            listener = _listener;
            _connection = null;
            _listener = null;
        }
        conn?.Close();
        listener?.Close();
    }

    private void ForceClose()
    {
        bool active;
        lock (_lock) active = IsActiveLocked();
        if (!active) return;
        // Em modo --management-client, fechar o canal faz o OpenVPN sair.
        CloseChannel();
    }

    private void WaitLoop()
    {
        Process? proc;
        lock (_lock) proc = _process;
        if (proc is null) return;

        proc.WaitForExit();
        var code = proc.ExitCode;

        lock (_lock)
        {
            _stop = true;
            _disconnectCts?.Cancel();
        }
        CloseChannel();

        var sockPath = _socketPath;
        if (sockPath.Length > 0 && File.Exists(sockPath))
        {
            try { File.Delete(sockPath); } catch (IOException) { }
        }

        bool wasUserDisconnect;
        string failMsg, fatal;
        lock (_lock)
        {
            wasUserDisconnect = _userDisconnect;
            failMsg = _failureMessage;
            fatal = _lastFatal;
            _process = null;
        }

        if (wasUserDisconnect)
        {
            SetState(ConnectionState.Disconnected, "Conexão encerrada.");
            Emit(new ExitedManagerEvent(new ExitedEvent(true, "Conexão encerrada.")));
        }
        else if (failMsg.Length > 0)
        {
            SetState(ConnectionState.Failed, failMsg);
            Emit(new ExitedManagerEvent(new ExitedEvent(false, failMsg)));
        }
        else if (code == 0)
        {
            SetState(ConnectionState.Disconnected, "Conexão encerrada.");
            Emit(new ExitedManagerEvent(new ExitedEvent(true, "Conexão encerrada.")));
        }
        else
        {
            var message = fatal.Length > 0 ? fatal : $"O OpenVPN encerrou inesperadamente (código {code}).";
            SetState(ConnectionState.Failed, message);
            Emit(new ExitedManagerEvent(new ExitedEvent(false, message)));
        }
    }
}
