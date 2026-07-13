using System;
using System.IO;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using ConectorVPN.Core;

namespace ConectorVPN.App;

public enum ModalKind { None, TwoFactor, Passphrase, GenericCredentials }

/// <summary>
/// Ponte observável entre o VpnManager (puro, sem UI) e o Avalonia —
/// equivalente ao papel que window.py + GLib.idle_add cumprem no Linux e
/// AppModel.swift no macOS. Todo evento do manager chega numa thread de
/// fundo e é remarshalled para a UI thread aqui via Dispatcher.UIThread.Post.
/// </summary>
public partial class AppModel : ObservableObject
{
    public VpnManager Manager { get; }

    [ObservableProperty] private ConnectionState _connectionState = ConnectionState.Disconnected;
    [ObservableProperty] private string _statusDetail = "";
    [ObservableProperty] private string _tunIp = "";
    [ObservableProperty] private string _trafficText = "";
    [ObservableProperty] private ModalKind _modal = ModalKind.None;
    [ObservableProperty] private NeedOtpEvent? _otpChallenge;
    [ObservableProperty] private NeedPassphraseEvent? _passphraseChallenge;
    [ObservableProperty] private NeedGenericCredentialsEvent? _genericCredentialsChallenge;
    [ObservableProperty] private string? _toast;

    [ObservableProperty] private ProfileInfo? _profileInfo;
    [ObservableProperty] private string _profilePath = "";
    [ObservableProperty] private string _username = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private bool _rememberPassword;

    /// <summary>
    /// true assim que Connect() é chamado com sucesso até o Exited chegar —
    /// controla o rótulo do botão e se o formulário fica desabilitado
    /// (equivalente a self._active em window.py / sessionActive no Swift).
    /// </summary>
    [ObservableProperty] private bool _sessionActive;

    public ObservableRingBuffer<string> LogLines { get; } = new(2000);

    private (string Username, string Password)? _pendingSecret;

    public AppModel()
    {
        Manager = new VpnManager(eventsCb: ev => Dispatcher.UIThread.Post(() => Handle(ev)));
        RestoreConfig();
    }

    public AppModel(VpnManager.SpawnOverride simuladoSpawnOverride)
    {
        Manager = new VpnManager(
            eventsCb: ev => Dispatcher.UIThread.Post(() => Handle(ev)),
            spawnOverride: simuladoSpawnOverride);
        RestoreConfig();
    }

    public string StatusTitle => ConnectionState switch
    {
        ConnectionState.Disconnected => "Desconectado",
        ConnectionState.Authorizing => "Autorizando…",
        ConnectionState.Connecting => "Conectando…",
        ConnectionState.WaitingTwoFactor => "Aguardando código 2FA…",
        ConnectionState.Connected => "Conectado",
        ConnectionState.Disconnecting => "Encerrando…",
        ConnectionState.Failed => "Falha na conexão",
        _ => ConnectionState.ToString(),
    };

    public string StatusDisplayDetail
    {
        get
        {
            if (ConnectionState == ConnectionState.Connected)
                return TunIp.Length == 0 ? "" : $"IP: {TunIp}";
            return StatusDetail == StatusTitle ? "" : StatusDetail;
        }
    }

    public string ActionLabel
    {
        get
        {
            if (!SessionActive) return "Entrar";
            return ConnectionState == ConnectionState.Connected ? "Desconectar" : "Cancelar";
        }
    }

    public bool IsBusy => ConnectionState is ConnectionState.Authorizing or ConnectionState.Connecting
        or ConnectionState.WaitingTwoFactor or ConnectionState.Disconnecting;

    // ------------------------------ Ações vindas da UI ------------------------------

    public void ActionTapped()
    {
        if (SessionActive) Manager.Disconnect();
        else ConnectTapped();
    }

    private void ConnectTapped()
    {
        if (ProfilePath.Length == 0)
        {
            Toast = "Selecione ou arraste um arquivo .ovpn primeiro.";
            return;
        }
        if (!File.Exists(ProfilePath))
        {
            Toast = "O arquivo do perfil não existe mais.";
            return;
        }
        if (Username.Trim().Length == 0 || Password.Length == 0)
        {
            Toast = "Preencha usuário e senha.";
            return;
        }

        SaveConfig();
        if (RememberPassword)
        {
            _pendingSecret = (Username, Password);
        }
        else
        {
            _pendingSecret = null;
            CredentialStore.Clear(ProfilePath, Username);
        }

        try
        {
            Manager.Connect(ProfilePath, Username, Password);
            SessionActive = true;
            LogLines.Clear();
        }
        catch (Exception ex)
        {
            Toast = ex.Message;
        }
    }

    public void ImportSelectedProfile(string path)
    {
        if (!path.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase) &&
            !path.EndsWith(".conf", StringComparison.OrdinalIgnoreCase))
        {
            Toast = "Escolha um arquivo .ovpn ou .conf.";
            return;
        }
        try
        {
            var result = ProfileImporter.ImportProfile(path, ConfigStore.ProfilesDir());
            ProfilePath = result.StoredPath;
            ProfileInfo = result.Info;
            if (result.Warnings.Count > 0) Toast = result.Warnings[0];
            SaveConfig();
        }
        catch (Exception ex)
        {
            Toast = $"Não foi possível importar o perfil: {ex.Message}";
        }
    }

    public void SubmitOtp(string otp)
    {
        Modal = ModalKind.None;
        try { Manager.SubmitOtp(otp); } catch (CredentialException) { }
    }

    public void SubmitPassphrase(string passphrase)
    {
        Modal = ModalKind.None;
        Manager.SubmitPassphrase(passphrase);
    }

    public void SubmitGenericCredentials(string kind, string user, string pass)
    {
        Modal = ModalKind.None;
        Manager.SubmitGenericCredentials(kind, user, pass);
    }

    public void CancelModal()
    {
        Modal = ModalKind.None;
        Manager.Cancel2Fa();
    }

    // ------------------------------ Eventos do manager (já na UI thread) ------------------------------

    private void Handle(ManagerEvent ev)
    {
        switch (ev)
        {
            case StateChangedManagerEvent { Payload: var sc }:
                ConnectionState = sc.State;
                StatusDetail = sc.Detail;
                if (sc.State == ConnectionState.Connected)
                {
                    TunIp = sc.TunIp;
                    if (_pendingSecret is { } pending)
                    {
                        _pendingSecret = null;
                        CredentialStore.Store(ProfilePath, pending.Username, pending.Password);
                    }
                }
                else
                {
                    TrafficText = "";
                }
                if (sc.State == ConnectionState.Failed && sc.Detail.Length > 0) Toast = sc.Detail;
                OnPropertyChanged(nameof(StatusTitle));
                OnPropertyChanged(nameof(StatusDisplayDetail));
                OnPropertyChanged(nameof(ActionLabel));
                OnPropertyChanged(nameof(IsBusy));
                break;

            case NeedOtpManagerEvent { Payload: var otp }:
                OtpChallenge = otp;
                Modal = ModalKind.TwoFactor;
                break;

            case NeedPassphraseManagerEvent { Payload: var p }:
                PassphraseChallenge = p;
                Modal = ModalKind.Passphrase;
                break;

            case NeedGenericCredentialsManagerEvent { Payload: var g }:
                GenericCredentialsChallenge = g;
                Modal = ModalKind.GenericCredentials;
                break;

            case LogManagerEvent { Payload: var log }:
                LogLines.Add(log.Line);
                break;

            case TrafficManagerEvent { Payload: var t }:
                TrafficText = $"↓ {HumanBytes(t.Rx)}  •  ↑ {HumanBytes(t.Tx)}";
                break;

            case ExitedManagerEvent { Payload: var exited }:
                Modal = ModalKind.None;
                SessionActive = false;
                if (exited.Clean)
                {
                    ConnectionState = ConnectionState.Disconnected;
                    StatusDetail = "";
                }
                OnPropertyChanged(nameof(StatusTitle));
                OnPropertyChanged(nameof(StatusDisplayDetail));
                OnPropertyChanged(nameof(ActionLabel));
                OnPropertyChanged(nameof(IsBusy));
                break;
        }
    }

    // ------------------------------ Configuração ------------------------------

    private void SaveConfig()
    {
        ConfigStore.Save(new AppConfig
        {
            ProfilePath = ProfilePath,
            ProfileName = ProfileInfo?.Name ?? "",
            Username = Username,
            RememberPassword = RememberPassword,
        });
    }

    private void RestoreConfig()
    {
        var cfg = ConfigStore.Load();
        Username = cfg.Username;
        RememberPassword = cfg.RememberPassword;
        if (cfg.ProfilePath.Length > 0 && File.Exists(cfg.ProfilePath))
        {
            ProfilePath = cfg.ProfilePath;
            try { ProfileInfo = ProfileImporter.InspectOvpn(cfg.ProfilePath); } catch { }
            if (cfg.RememberPassword && cfg.Username.Length > 0)
            {
                var saved = CredentialStore.Lookup(cfg.ProfilePath, cfg.Username);
                if (saved is not null) Password = saved;
            }
        }
    }

    private static string HumanBytes(long count)
    {
        double value = count;
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        for (var i = 0; i < units.Length; i++)
        {
            if (value < 1024 || i == units.Length - 1)
                return units[i] == "B" ? $"{value:F0} {units[i]}" : $"{value:F1} {units[i]}";
            value /= 1024;
        }
        return $"{count} B";
    }
}
