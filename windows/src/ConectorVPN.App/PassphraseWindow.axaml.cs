using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace ConectorVPN.App;

public partial class PassphraseWindow : Window
{
    public PassphraseWindow()
    {
        InitializeComponent();
        Opened += (_, _) =>
        {
            if (DataContext is AppModel { PassphraseChallenge: { } challenge })
                PromptText.Text = challenge.Prompt;
            PassphraseBox.Focus();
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
        var value = PassphraseBox.Text ?? "";
        if (value.Length == 0) return;
        Model?.SubmitPassphrase(value);
        Close();
    }

    private void OnCancel(object? sender, RoutedEventArgs e)
    {
        Model?.CancelModal();
        Close();
    }
}
