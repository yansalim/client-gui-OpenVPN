using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using ConectorVPN.Core;

namespace ConectorVPN.App;

/// <summary>
/// Janela flutuante de 2FA — janela própria (não sheet/dialog preso à
/// principal), para realmente "flutuar" como nas versões Linux/macOS.
/// </summary>
public partial class TwoFactorWindow : Window
{
    public TwoFactorWindow()
    {
        InitializeComponent();
        Opened += (_, _) =>
        {
            if (DataContext is AppModel { OtpChallenge: { } challenge })
            {
                ChallengeText.Text = challenge.Text.Length > 0 ? challenge.Text : "Digite o código de verificação (2FA).";
                OtpBox.PasswordChar = challenge.Echo ? '\0' : '●';
            }
            OtpBox.Focus();
        };
    }

    private AppModel? Model => DataContext as AppModel;

    private void OnOtpKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) Submit();
    }

    private void OnSubmit(object? sender, RoutedEventArgs e) => Submit();

    private void Submit()
    {
        var otp = OtpBox.Text ?? "";
        if (otp.Length == 0) return;
        Model?.SubmitOtp(otp);
        Close();
    }

    private void OnCancel(object? sender, RoutedEventArgs e)
    {
        Model?.CancelModal();
        Close();
    }
}
