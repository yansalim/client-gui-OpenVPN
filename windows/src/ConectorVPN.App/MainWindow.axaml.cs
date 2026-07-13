using System;
using System.Linq;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using ConectorVPN.Core;

namespace ConectorVPN.App;

public partial class MainWindow : Window
{
    private bool _passwordVisible;
    private bool _quitAfterDisconnect;

    public MainWindow()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => Rewire();
        DropZone.AddHandler(DragDrop.DropEvent, OnDrop);
        DropZone.AddHandler(DragDrop.DragOverEvent, OnDragOver);
        Closing += OnClosing;
    }

    private AppModel? Model => DataContext as AppModel;

    private void Rewire()
    {
        if (Model is null) return;
        Model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(AppModel.ProfileInfo))
                Dispatcher.UIThread.Post(UpdateDropZoneLabels);
            if (e.PropertyName is nameof(AppModel.Modal))
                Dispatcher.UIThread.Post(HandleModalChanged);
        };
        UpdateDropZoneLabels();
    }

    private void UpdateDropZoneLabels()
    {
        var info = Model?.ProfileInfo;
        DropTitleText.Text = info?.Name ?? "Arraste o arquivo .ovpn aqui";
        DropSubtitleText.Text = info is null
            ? "ou clique para escolher"
            : (info.RemoteHost.Length > 0 ? $"Servidor: {info.RemoteHost}" : info.Path);
    }

    private void OnTogglePassword(object? sender, RoutedEventArgs e)
    {
        _passwordVisible = !_passwordVisible;
        PasswordTextBox.PasswordChar = _passwordVisible ? '\0' : '●';
    }

    private async void OnDropZonePressed(object? sender, PointerPressedEventArgs e)
    {
        if (Model is null) return;
        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null) return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Escolher perfil OpenVPN",
            AllowMultiple = false,
            FileTypeFilter =
            [
                new FilePickerFileType("Perfis OpenVPN (*.ovpn, *.conf)") { Patterns = ["*.ovpn", "*.conf"] },
            ],
        });

        var path = files.FirstOrDefault()?.TryGetLocalPath();
        if (path is not null) Model.ImportSelectedProfile(path);
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        e.DragEffects = e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;
    }

    private void OnDrop(object? sender, DragEventArgs e)
    {
        if (Model is null) return;
        var files = e.DataTransfer.TryGetFiles();
        var path = files?.FirstOrDefault()?.TryGetLocalPath();
        if (path is not null) Model.ImportSelectedProfile(path);
    }

    private void OnActionClicked(object? sender, RoutedEventArgs e) => Model?.ActionTapped();

    private void HandleModalChanged()
    {
        if (Model is null) return;
        switch (Model.Modal)
        {
            case ModalKind.TwoFactor:
                new TwoFactorWindow { DataContext = Model }.Show(this);
                break;
            case ModalKind.Passphrase:
                new PassphraseWindow { DataContext = Model }.Show(this);
                break;
            case ModalKind.GenericCredentials:
                new GenericCredentialsWindow { DataContext = Model }.Show(this);
                break;
        }
    }

    private void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (Model is not { SessionActive: true } model || _quitAfterDisconnect)
            return;

        e.Cancel = true;
        var dialog = new ConfirmDialog(
            "Desconectar e sair?",
            "A VPN ainda está conectada. Sair do aplicativo vai encerrar a conexão.",
            "Desconectar e sair");
        dialog.Confirmed += () =>
        {
            _quitAfterDisconnect = true;
            model.Manager.Disconnect();
            Dispatcher.UIThread.Post(async () =>
            {
                await System.Threading.Tasks.Task.Delay(TimeSpan.FromSeconds(8));
                Close();
            });
        };
        dialog.ShowDialog(this);
    }
}
