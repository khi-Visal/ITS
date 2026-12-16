using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;

namespace ITS.Uninstaller;

internal static class Program
{
    private const string UninstallRegPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\ITS_PRO";

    [STAThread]
    private static int Main(string[] args)
    {
        bool silent = args.Any(a =>
            a.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("--silent", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/quiet", StringComparison.OrdinalIgnoreCase));

        string selfPath = Assembly.GetExecutingAssembly().Location;
        string installDir = Path.GetDirectoryName(selfPath) ?? AppDomain.CurrentDomain.BaseDirectory;

        string? dirOverride = args.FirstOrDefault(a => a.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase));
        if (dirOverride != null)
            installDir = dirOverride.Substring("--dir=".Length).Trim().Trim('"');

        if (silent)
        {
            PerformUninstall(installDir, selfPath, scheduleSelfDelete: !args.Contains("--no-self-delete"));
            return 0;
        }

        Application app = new();
        Window win = BuildUninstallWindow(installDir, selfPath);
        app.Run(win);
        return 0;
    }

    private static SolidColorBrush BrushHex(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));

    private static Window BuildUninstallWindow(string installDir, string selfPath)
    {
        Window win = new()
        {
            Title = "Uninstall ITS PRO",
            Width = 500,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            WindowStyle = WindowStyle.None,
            AllowsTransparency = true,
            Background = Brushes.Transparent,
            ResizeMode = ResizeMode.NoResize,
            FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI, Noto Sans Khmer, Khmer OS Battambang")
        };

        Border card = new()
        {
            Background = BrushHex("#0F172A"),
            BorderBrush = BrushHex("#334155"),
            BorderThickness = new Thickness(1.5),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(24),
            Margin = new Thickness(12)
        };
        card.MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == MouseButtonState.Pressed) win.DragMove();
        };

        StackPanel root = new();

        TextBlock title = new()
        {
            Text = "លុបការដំឡើង ITS PRO / Uninstall ITS PRO",
            FontSize = 17,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#F8FAFC")
        };

        TextBlock sub = new()
        {
            Text = $"ទីតាំងដំឡើង / Location: {installDir}",
            FontSize = 12,
            Foreground = BrushHex("#38BDF8"),
            Margin = new Thickness(0, 6, 0, 12),
            TextWrapping = TextWrapping.Wrap
        };

        TextBlock body = new()
        {
            Text = "តើអ្នកចង់លុបកម្មវិធី ITS PRO និង Shortcut ចេញពីកុំព្យូទ័រនេះមែនទេ?\n" +
                   "Do you want to remove ITS PRO and its shortcuts from this computer?",
            FontSize = 13.5,
            Foreground = BrushHex("#CBD5E1"),
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 22
        };

        Border safeNote = new()
        {
            Background = BrushHex("#0E2E27"),
            BorderBrush = BrushHex("#10B981"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 8, 12, 8),
            Margin = new Thickness(0, 14, 0, 18)
        };
        safeNote.Child = new TextBlock
        {
            Text = "🔒 ឯកសារផ្ទាល់ខ្លួនរបស់អ្នកទាំងអស់មិនត្រូវបានប៉ះពាល់ 100% ឡើយ។\n   100% of your personal files and documents remain untouched.",
            FontSize = 12,
            Foreground = BrushHex("#6EE7B7"),
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 19
        };

        StackPanel btnRow = new()
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right
        };

        Button btnCancel = CreateActionButton("បោះបង់ / Cancel", "#1E293B", "#475569", "#F1F5F9");
        btnCancel.Margin = new Thickness(0, 0, 10, 0);
        btnCancel.Click += (_, _) => win.Close();

        Button btnRemove = CreateActionButton("🗑️ លុបការដំឡើង / Uninstall", "#DC2626", "#F87171", "#FFFFFF");
        btnRemove.Click += (_, _) =>
        {
            btnRemove.IsEnabled = false;
            btnCancel.IsEnabled = false;
            PerformUninstall(installDir, selfPath, scheduleSelfDelete: true);
            MessageBox.Show(
                win,
                "បានលុបការដំឡើងកម្មវិធី ITS PRO រួចរាល់ដោយស្អាត!\nITS PRO has been cleanly uninstalled.",
                "ITS PRO — Uninstalled",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            win.Close();
        };

        btnRow.Children.Add(btnCancel);
        btnRow.Children.Add(btnRemove);

        root.Children.Add(title);
        root.Children.Add(sub);
        root.Children.Add(body);
        root.Children.Add(safeNote);
        root.Children.Add(btnRow);

        card.Child = root;
        win.Content = card;
        return win;
    }

    private static Button CreateActionButton(string text, string bgHex, string borderHex, string fgHex)
    {
        Button btn = new()
        {
            Content = text,
            Foreground = BrushHex(fgHex),
            Background = BrushHex(bgHex),
            BorderBrush = BrushHex(borderHex),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(16, 9, 16, 9),
            FontWeight = FontWeights.SemiBold,
            FontSize = 12.5,
            Cursor = Cursors.Hand
        };

        FrameworkElementFactory bd = new(typeof(Border));
        bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
        bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

        FrameworkElementFactory cp = new(typeof(ContentPresenter));
        cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        bd.AppendChild(cp);

        btn.Template = new ControlTemplate(typeof(Button)) { VisualTree = bd };
        return btn;
    }

    private static void PerformUninstall(string installDir, string selfPath, bool scheduleSelfDelete)
    {
        // 1. Gracefully stop running ITS.exe inside installDir
        string targetItsExe = Path.Combine(installDir, "ITS.exe");
        foreach (Process p in Process.GetProcessesByName("ITS"))
        {
            try
            {
                string? pFile = null;
                try { pFile = p.MainModule?.FileName; } catch { }
                if (pFile == null || pFile.Equals(targetItsExe, StringComparison.OrdinalIgnoreCase))
                {
                    p.Kill();
                    p.WaitForExit(3000);
                }
            }
            catch { }
            finally { p.Dispose(); }
        }

        Thread.Sleep(250);

        // 2. Remove installed app files (strictly known ITS files only — never wildcard delete user files!)
        string[] knownFiles = ["ITS.exe", "ITS_User_Guide.pdf", "its.ico", "ITS.exe.sha256"];
        foreach (string f in knownFiles)
        {
            string full = Path.Combine(installDir, f);
            try { if (File.Exists(full)) File.Delete(full); } catch { }
        }

        // 3. Remove Desktop & Start Menu shortcuts
        try
        {
            string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ITS PRO.lnk");
            if (File.Exists(desktopLnk)) File.Delete(desktopLnk);
        }
        catch { }

        try
        {
            string startDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "ITS PRO");
            if (Directory.Exists(startDir)) Directory.Delete(startDir, recursive: true);
        }
        catch { }

        // 4. Remove Windows Uninstall registry entry
        try { Registry.CurrentUser.DeleteSubKeyTree(UninstallRegPath, throwOnMissingSubKey: false); } catch { }
        try { Registry.LocalMachine.DeleteSubKeyTree(UninstallRegPath, throwOnMissingSubKey: false); } catch { }

        // 5. Schedule self-delete of Uninstall_ITS.exe and empty install folder after process exits
        if (scheduleSelfDelete && File.Exists(selfPath))
        {
            try
            {
                string cmdArgs = $"/c ping 127.0.0.1 -n 2 >nul & del /f /q \"{selfPath}\" >nul 2>&1 & rmdir \"{installDir}\" >nul 2>&1";
                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = cmdArgs,
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    WindowStyle = ProcessWindowStyle.Hidden
                });
            }
            catch { }
        }
    }
}
