using System;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ConectorVPN.App;

public partial class ConfirmDialog : Window
{
    public event Action? Confirmed;

    public ConfirmDialog() : this("", "", "Confirmar")
    {
    }

    public ConfirmDialog(string title, string body, string confirmLabel)
    {
        InitializeComponent();
        TitleText.Text = title;
        BodyText.Text = body;
        ConfirmButton.Content = confirmLabel;
    }

    private void OnConfirm(object? sender, RoutedEventArgs e)
    {
        Close();
        Confirmed?.Invoke();
    }

    private void OnCancel(object? sender, RoutedEventArgs e) => Close();
}
