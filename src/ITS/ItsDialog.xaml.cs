using System.Windows;
using System.Windows.Media;
using ITS.Core;

namespace ITS;

public partial class ItsDialog : Window
{
    public bool Confirmed { get; private set; }

    private ItsDialog()
    {
        InitializeComponent();
    }

    public static bool Confirm(
        Window? owner,
        string title,
        string subtitle,
        string body,
        string? safetyNote = null,
        string icon = "🛡️")
    {
        ItsDialog dlg = new()
        {
            Owner = owner,
            ShowInTaskbar = owner == null
        };
        dlg.TxtIcon.Text = icon;
        dlg.TxtTitle.Text = title;
        dlg.TxtSubtitle.Text = subtitle;
        dlg.TxtBody.Text = body;

        if (!string.IsNullOrWhiteSpace(safetyNote))
        {
            dlg.SafetyBox.Visibility = Visibility.Visible;
            dlg.TxtSafety.Text = $"🛡 {safetyNote}";
        }

        dlg.BtnNo.Visibility = Visibility.Visible;
        dlg.BtnNo.Content = L.T("Cancel", "បោះបង់");
        dlg.BtnYes.Content = L.T("Yes, Proceed", "បាទ/ចាស យល់ព្រម");
        dlg.ShowDialog();
        return dlg.Confirmed;
    }

    public static void Info(
        Window? owner,
        string title,
        string body,
        bool isSuccess = true,
        string? detailsLog = null)
    {
        ItsDialog dlg = new()
        {
            Owner = owner,
            ShowInTaskbar = owner == null
        };

        dlg.TxtIcon.Text = isSuccess ? "✅" : "⚠️";
        dlg.TxtTitle.Text = title;
        dlg.TxtSubtitle.Text = isSuccess
            ? L.T("Completed Safely", "បានបញ្ចប់ដោយសុវត្ថិភាព")
            : L.T("Notice", "កំណត់សម្គាល់");

        dlg.IconBadge.Background = isSuccess
            ? new SolidColorBrush(Color.FromRgb(15, 41, 37))
            : new SolidColorBrush(Color.FromRgb(43, 34, 18));
        dlg.IconBadge.BorderBrush = isSuccess
            ? new SolidColorBrush(Color.FromRgb(16, 185, 129))
            : new SolidColorBrush(Color.FromRgb(245, 158, 11));

        dlg.TxtBody.Text = body;

        if (!string.IsNullOrWhiteSpace(detailsLog))
        {
            dlg.TxtDetails.Visibility = Visibility.Visible;
            dlg.TxtDetails.Text = detailsLog.Trim();
        }

        dlg.BtnNo.Visibility = Visibility.Collapsed;
        dlg.BtnYes.Content = L.T("OK", "យល់ព្រម");
        dlg.ShowDialog();
    }

    private void BtnYes_Click(object sender, RoutedEventArgs e)
    {
        Confirmed = true;
        Close();
    }

    private void BtnNo_Click(object sender, RoutedEventArgs e)
    {
        Confirmed = false;
        Close();
    }
}
