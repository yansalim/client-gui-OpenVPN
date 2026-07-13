using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace ConectorVPN.App;

/// <summary>Credenciais extras pedidas pelo OpenVPN fora do fluxo padrão (ex.: HTTP Proxy).</summary>
public partial class GenericCredentialsWindow : Window
{
    public GenericCredentialsWindow()
    {
        InitializeComponent();
        Opened += (_, _) =>
        {
            if (DataContext is AppModel { GenericCredentialsChallenge: { } challenge })
                KindText.Text = $"Credenciais: {challenge.Kind}";
            UsernameBox.Focus();
        };
    }

    private AppModel? Model => DataContext as AppModel;

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) Submit();
    }

    private void OnSubmit(object? sender, RoutedEventArgs e) => Submit();

    private void Submit()
    {
        if (Model?.GenericCredentialsChallenge is not { } challenge) return;
        Model.SubmitGenericCredentials(challenge.Kind, UsernameBox.Text ?? "", PasswordBox.Text ?? "");
        Close();
    }

    private void OnCancel(object? sender, RoutedEventArgs e)
    {
        Model?.CancelModal();
        Close();
    }
}
