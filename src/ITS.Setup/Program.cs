using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using IOPath = System.IO.Path;
using ShapePath = System.Windows.Shapes.Path;

namespace ITS.Setup;

internal static class Program
{
    private const string AppVersion = "5.4.0";
    private const string UninstallRegPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\ITS_PRO";

    [STAThread]
    private static int Main(string[] args)
    {
        bool silent = args.Any(a =>
            a.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("--silent", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/quiet", StringComparison.OrdinalIgnoreCase));

        bool noLaunch = args.Any(a => a.Equals("--no-launch", StringComparison.OrdinalIgnoreCase));
        bool noShortcuts = args.Any(a => a.Equals("--no-shortcuts", StringComparison.OrdinalIgnoreCase));

        string defaultDir = IOPath.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs",
            "ITS PRO");

        string? dirArg = args.FirstOrDefault(a => a.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase));
        if (dirArg != null)
            defaultDir = dirArg.Substring("--dir=".Length).Trim().Trim('"');

        if (silent)
        {
            try
            {
                InstallPayloadAsync(
                    defaultDir,
                    createDesktopShortcut: !noShortcuts,
                    createStartMenuShortcut: !noShortcuts,
                    registerUninstaller: !noShortcuts,
                    progress: null).GetAwaiter().GetResult();

                if (!noLaunch)
                {
                    string exe = IOPath.Combine(defaultDir, "ITS.exe");
                    if (File.Exists(exe))
                        Process.Start(new ProcessStartInfo { FileName = exe, WorkingDirectory = defaultDir, UseShellExecute = true });
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Setup failed: " + ex.Message);
                return 1;
            }
        }

        FontFamily uiFont = PrepareEmbeddedKhmerFont();
        Application app = new();
        SetupWizardWindow win = new(defaultDir, uiFont);
        app.Run(win);
        return 0;
    }

    private static FontFamily PrepareEmbeddedKhmerFont()
    {
        try
        {
            string fontDir = IOPath.Combine(IOPath.GetTempPath(), "ITS_Setup_Fonts_v5");
            Directory.CreateDirectory(fontDir);
            ExtractEmbeddedResourceToFile("NotoSansKhmer-Regular.ttf", IOPath.Combine(fontDir, "NotoSansKhmer-Regular.ttf"));
            ExtractEmbeddedResourceToFile("NotoSansKhmer-Bold.ttf", IOPath.Combine(fontDir, "NotoSansKhmer-Bold.ttf"));
            Uri baseUri = new(fontDir.TrimEnd('\\') + "\\");
            return new FontFamily(baseUri, "Segoe UI Variable Text, Segoe UI, ./#Noto Sans Khmer, Noto Sans Khmer, Khmer OS Battambang");
        }
        catch
        {
            return new FontFamily("Segoe UI Variable Text, Segoe UI, Noto Sans Khmer, Khmer OS Battambang");
        }
    }

    internal static void ExtractEmbeddedResourceToFile(string resourceName, string targetFile)
    {
        using Stream? s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName);
        if (s == null) return;
        if (File.Exists(targetFile) && new FileInfo(targetFile).Length == s.Length) return;
        using FileStream fs = new(targetFile, FileMode.Create, FileAccess.Write, FileShare.Read);
        s.CopyTo(fs);
    }

    internal static BitmapImage? LoadEmbeddedLogo()
    {
        try
        {
            using Stream? s = Assembly.GetExecutingAssembly().GetManifestResourceStream("its_256.png");
            if (s == null) return null;
            MemoryStream ms = new();
            s.CopyTo(ms);
            ms.Position = 0;
            BitmapImage bmp = new();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    internal static Task InstallPayloadAsync(
        string installDir,
        bool createDesktopShortcut,
        bool createStartMenuShortcut,
        bool registerUninstaller,
        IProgress<(double Percent, string StatusEn, string StatusKh)>? progress)
    {
        return Task.Run(() =>
        {
            progress?.Report((5, "Preparing target directory...", "កំពុងរៀបចំថតសម្រាប់ដំឡើង..."));
            Directory.CreateDirectory(installDir);

            // Stop any running ITS.exe inside target folder for seamless upgrade
            string targetExe = IOPath.Combine(installDir, "ITS.exe");
            foreach (Process p in Process.GetProcessesByName("ITS"))
            {
                try
                {
                    string? pFile = null;
                    try { pFile = p.MainModule?.FileName; } catch { }
                    if (pFile != null && pFile.Equals(targetExe, StringComparison.OrdinalIgnoreCase))
                    {
                        p.Kill();
                        p.WaitForExit(3000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }

            using Stream? payloadStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")
                ?? throw new InvalidOperationException("Embedded setup payload stream is missing.");

            using ZipArchive archive = new(payloadStream, ZipArchiveMode.Read);
            long totalBytes = Math.Max(1L, archive.Entries.Sum(e => e.Length));
            long writtenBytes = 0;
            byte[] buffer = new byte[65536];

            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                string outFile = IOPath.Combine(installDir, entry.Name);
                progress?.Report((
                    10 + (writtenBytes * 72.0 / totalBytes),
                    $"Installing {entry.Name}...",
                    $"កំពុងបញ្ចូលឯកសារ {entry.Name}..."));

                using Stream entryStream = entry.Open();
                using FileStream outStream = new(outFile, FileMode.Create, FileAccess.Write, FileShare.None);
                int read;
                while ((read = entryStream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    outStream.Write(buffer, 0, read);
                    writtenBytes += read;
                    double pct = 10 + Math.Min(75.0, writtenBytes * 75.0 / totalBytes);
                    progress?.Report((
                        pct,
                        $"Extracting {entry.Name} ({Math.Round(pct)}%)...",
                        $"កំពុងស្រង់ឯកសារ {entry.Name} ({Math.Round(pct)}%)..."));
                }
            }

            string icoPath = IOPath.Combine(installDir, "its.ico");
            string iconRef = File.Exists(icoPath) ? icoPath : $"{targetExe},0";
            string guidePdf = IOPath.Combine(installDir, "ITS_User_Guide.pdf");
            string uninstallExe = IOPath.Combine(installDir, "Uninstall_ITS.exe");

            if (createDesktopShortcut)
            {
                progress?.Report((88, "Creating Desktop shortcut...", "កំពុងបង្កើត Shortcut លើអេក្រង់ Desktop..."));
                string desktopLnk = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ITS PRO.lnk");
                CreateWindowsShortcut(
                    desktopLnk,
                    targetExe,
                    "",
                    installDir,
                    iconRef,
                    "ITS PRO v5.4 — Ultra-Fast Smart IT Support, Cyber Defense, Network & CCTV Suite");
            }

            if (createStartMenuShortcut)
            {
                progress?.Report((93, "Creating Start Menu shortcuts...", "កំពុងបង្កើតបញ្ជីក្នុង Start Menu..."));
                string startFolder = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "ITS PRO");
                Directory.CreateDirectory(startFolder);

                CreateWindowsShortcut(
                    IOPath.Combine(startFolder, "ITS PRO.lnk"),
                    targetExe,
                    "",
                    installDir,
                    iconRef,
                    "Launch ITS PRO v5.4");

                if (File.Exists(guidePdf))
                {
                    CreateWindowsShortcut(
                        IOPath.Combine(startFolder, "ITS PRO User Guide (PDF).lnk"),
                        guidePdf,
                        "",
                        installDir,
                        guidePdf,
                        "ITS PRO Bilingual User Guide (PDF)");
                }

                if (File.Exists(uninstallExe))
                {
                    CreateWindowsShortcut(
                        IOPath.Combine(startFolder, "Uninstall ITS PRO.lnk"),
                        uninstallExe,
                        "",
                        installDir,
                        iconRef,
                        "Uninstall ITS PRO");
                }
            }

            if (registerUninstaller)
            {
                progress?.Report((97, "Registering in Windows Installed Apps...", "កំពុងចុះឈ្មោះក្នុង Windows Installed Apps..."));
                RegisterWindowsUninstallEntry(installDir, targetExe, uninstallExe);
            }

            progress?.Report((100, "Installation completed successfully!", "បានដំឡើងកម្មវិធី ITS PRO v5.4 ដោយជោគជ័យ 100%!"));
        });
    }

    private static void CreateWindowsShortcut(
        string shortcutPath,
        string targetPath,
        string arguments,
        string workingDir,
        string iconLocation,
        string description)
    {
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            object? shell = Activator.CreateInstance(shellType);
            if (shell == null) return;

            object? shortcut = shellType.InvokeMember(
                "CreateShortcut",
                BindingFlags.InvokeMethod,
                null,
                shell,
                new object[] { shortcutPath });
            if (shortcut == null) return;

            Type lnkType = shortcut.GetType();
            lnkType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
            if (!string.IsNullOrEmpty(arguments))
                lnkType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { arguments });
            lnkType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDir });
            lnkType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { iconLocation });
            lnkType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
            lnkType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
        }
        catch { }
    }

    private static void RegisterWindowsUninstallEntry(string installDir, string mainExe, string uninstallExe)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.CreateSubKey(UninstallRegPath, writable: true);
            if (key == null) return;

            long sizeKb = 63500;
            try
            {
                if (File.Exists(mainExe))
                    sizeKb = Math.Max(1024, new FileInfo(mainExe).Length / 1024);
            }
            catch { }

            key.SetValue("DisplayName", "ITS PRO v5.4 — Smart IT Support, Cyber Defense & CCTV Suite", RegistryValueKind.String);
            key.SetValue("DisplayVersion", AppVersion, RegistryValueKind.String);
            key.SetValue("Publisher", "KHI VISAL (@KHIVISAL)", RegistryValueKind.String);
            key.SetValue("DisplayIcon", $"{mainExe},0", RegistryValueKind.String);
            key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
            key.SetValue("UninstallString", $"\"{uninstallExe}\"", RegistryValueKind.String);
            key.SetValue("QuietUninstallString", $"\"{uninstallExe}\" --silent", RegistryValueKind.String);
            key.SetValue("URLInfoAbout", "https://t.me/KHIVISAL", RegistryValueKind.String);
            key.SetValue("HelpLink", "https://khi-visal.github.io/ITS/", RegistryValueKind.String);
            key.SetValue("EstimatedSize", (int)sizeKb, RegistryValueKind.DWord);
            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
        catch { }
    }
}

internal sealed class SetupWizardWindow : Window
{
    private bool _isKhmer = true;
    private bool _isLightMode;
    private bool _isInstalling;
    private bool _isFinished;

    private readonly Border _outerCard;
    private readonly Border _folderCard;
    private readonly Border _optionsCard;
    private readonly Border _guaranteeBox;
    private readonly TextBox _txtPath;
    private readonly Button _btnBrowse;
    private readonly Button _btnTheme;
    private readonly ShapePath _sunPath;
    private readonly ShapePath _moonPath;
    private readonly TextBlock _txtLangBadge;
    private readonly TextBlock _lblTitle;
    private readonly TextBlock _lblSub;
    private readonly TextBlock _lblPathHeader;
    private readonly CheckBox _chkDesktop;
    private readonly CheckBox _chkStartMenu;
    private readonly CheckBox _chkLaunchNow;
    private readonly TextBlock _lblGuarantee;
    private readonly TextBlock _lblStatus;
    private readonly ProgressBar _progressBar;
    private readonly Button _btnPrimary;
    private readonly Button _btnCancel;
    private readonly TextBlock _lblTelegram;

    public SetupWizardWindow(string defaultPath, FontFamily appFont)
    {
        Title = "ITS PRO v5.4 Setup";
        Width = 620;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        WindowStyle = WindowStyle.None;
        AllowsTransparency = true;
        Background = Brushes.Transparent;
        ResizeMode = ResizeMode.NoResize;
        FontFamily = appFont;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
        TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

        _outerCard = new Border
        {
            CornerRadius = new CornerRadius(16),
            BorderThickness = new Thickness(1.5),
            Padding = new Thickness(24, 20, 24, 22),
            Margin = new Thickness(14),
            Effect = new DropShadowEffect { BlurRadius = 26, ShadowDepth = 6, Opacity = 0.48, Color = Colors.Black }
        };
        _outerCard.MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == MouseButtonState.Pressed && _txtPath?.IsKeyboardFocusWithin != true)
                DragMove();
        };

        StackPanel root = new();

        // === HEADER ROW ===
        Grid header = new();
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        Image logoImg = new()
        {
            Width = 52,
            Height = 52,
            Source = Program.LoadEmbeddedLogo(),
            Margin = new Thickness(0, 0, 14, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        RenderOptions.SetBitmapScalingMode(logoImg, BitmapScalingMode.HighQuality);
        Grid.SetColumn(logoImg, 0);

        StackPanel titleStack = new() { VerticalAlignment = VerticalAlignment.Center };
        StackPanel brandRow = new() { Orientation = Orientation.Horizontal };
        _lblTitle = new TextBlock { FontSize = 18.5, FontWeight = FontWeights.Bold };
        Border verBadge = new()
        {
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(7, 2, 7, 2),
            Margin = new Thickness(8, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Background = new LinearGradientBrush(
                (Color)ColorConverter.ConvertFromString("#7C3AED"),
                (Color)ColorConverter.ConvertFromString("#0891B2"),
                45)
        };
        verBadge.Child = new TextBlock
        {
            Text = "v5.4 SETUP",
            FontSize = 10,
            FontWeight = FontWeights.Bold,
            Foreground = Brushes.White
        };
        brandRow.Children.Add(_lblTitle);
        brandRow.Children.Add(verBadge);

        _lblSub = new TextBlock { FontSize = 12, Margin = new Thickness(0, 3, 0, 0) };
        titleStack.Children.Add(brandRow);
        titleStack.Children.Add(_lblSub);
        Grid.SetColumn(titleStack, 1);

        // Top-right Icon Buttons: Theme (Sun/Moon) + Translate (文/A) + Close (✕)
        StackPanel topTools = new() { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };

        _sunPath = new ShapePath
        {
            Width = 16,
            Height = 16,
            Stretch = Stretch.Uniform,
            Fill = BrushHex("#FBBF24"),
            Data = Geometry.Parse("M12 7c-2.76 0-5 2.24-5 5s2.24 5 5 5 5-2.24 5-5-2.24-5-5-5zM2 13h2c.55 0 1-.45 1-1s-.45-1-1-1H2c-.55 0-1 .45-1 1s.45 1 1 1zm18 0h2c.55 0 1-.45 1-1s-.45-1-1-1h-2c-.55 0-1 .45-1 1s.45 1 1 1zM11 2v2c0 .55.45 1 1 1s1-.45 1-1V2c0-.55-.45-1-1-1s-1 .45-1 1zm0 18v2c0 .55.45 1 1 1s1-.45 1-1v-2c0-.55-.45-1-1-1s-1 .45-1 1z")
        };
        _moonPath = new ShapePath
        {
            Width = 15,
            Height = 15,
            Stretch = Stretch.Uniform,
            Fill = BrushHex("#4F46E5"),
            Visibility = Visibility.Collapsed,
            Data = Geometry.Parse("M12.3 4.9c.4-.2.6-.7.5-1.1s-.6-.8-1.1-.8c-4.9.1-8.7 4.1-8.7 9 0 5 4 9 9 9 3.8 0 7.1-2.4 8.4-5.9.2-.4 0-.9-.4-1.2-.4-.3-.9-.2-1.2.1-1 .9-2.3 1.4-3.7 1.4-3.1 0-5.7-2.5-5.7-5.7 0-2.1 1.1-4 2.9-4.8z")
        };
        Grid themeIconGrid = new();
        themeIconGrid.Children.Add(_sunPath);
        themeIconGrid.Children.Add(_moonPath);
        _btnTheme = CreateStyledButton(themeIconGrid, 34, new Thickness(0));
        _btnTheme.Height = 32;
        _btnTheme.Margin = new Thickness(0, 0, 6, 0);
        _btnTheme.Click += (_, _) =>
        {
            _isLightMode = !_isLightMode;
            ApplyTheme();
        };

        StackPanel langContent = new() { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        langContent.Children.Add(new ShapePath
        {
            Width = 15,
            Height = 15,
            Stretch = Stretch.Uniform,
            Fill = BrushHex("#0EA5E9"),
            Data = Geometry.Parse("M12.87 15.07l-2.54-2.51.03-.03A17.52 17.52 0 0014.07 6H17V4h-7V2H8v2H1v2h11.17C11.5 7.92 10.44 9.75 9 11.35 8.07 10.32 7.3 9.19 6.69 8h-2c.73 1.63 1.73 3.17 2.98 4.56l-5.09 5.02L4 19l5-5 3.11 3.11.76-2.04zM18.5 10h-2L12 22h2l1.12-3h4.75L21 22h2l-4.5-12zm-2.62 7l1.62-4.33L19.12 17h-3.24z")
        });
        _txtLangBadge = new TextBlock
        {
            Text = "KH",
            FontSize = 10,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0EA5E9"),
            Margin = new Thickness(4, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        langContent.Children.Add(_txtLangBadge);
        Button btnLang = CreateStyledButton(langContent, 50, new Thickness(6, 0, 6, 0));
        btnLang.Height = 32;
        btnLang.Margin = new Thickness(0, 0, 6, 0);
        btnLang.Click += (_, _) =>
        {
            _isKhmer = !_isKhmer;
            ApplyText();
        };

        Button btnCloseTop = CreateStyledButton(new TextBlock { Text = "✕", FontWeight = FontWeights.Bold }, 32, new Thickness(0));
        btnCloseTop.Height = 32;
        btnCloseTop.Click += (_, _) => { if (!_isInstalling) Close(); };

        topTools.Children.Add(_btnTheme);
        topTools.Children.Add(btnLang);
        topTools.Children.Add(btnCloseTop);
        Grid.SetColumn(topTools, 2);

        header.Children.Add(logoImg);
        header.Children.Add(titleStack);
        header.Children.Add(topTools);
        root.Children.Add(header);

        // === INSTALL LOCATION CARD ===
        _folderCard = new Border
        {
            CornerRadius = new CornerRadius(11),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(14, 11, 14, 12),
            Margin = new Thickness(0, 16, 0, 10)
        };
        StackPanel folderStack = new();
        _lblPathHeader = new TextBlock { FontSize = 11.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) };

        Grid pathRow = new();
        pathRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        pathRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _txtPath = new TextBox
        {
            Text = defaultPath,
            FontSize = 12.5,
            Padding = new Thickness(9, 6, 9, 6),
            BorderThickness = new Thickness(1),
            VerticalContentAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        Grid.SetColumn(_txtPath, 0);

        _btnBrowse = CreateStyledButton("📂 Browse...", 115, new Thickness(12, 6, 12, 6));
        _btnBrowse.Click += (_, _) =>
        {
            using var dlg = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = _isKhmer ? "ជ្រើសរើសថតសម្រាប់ដំឡើង ITS PRO" : "Select installation folder for ITS PRO",
                SelectedPath = _txtPath.Text
            };
            if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
            {
                string chosen = dlg.SelectedPath;
                if (!chosen.EndsWith("ITS PRO", StringComparison.OrdinalIgnoreCase))
                    chosen = IOPath.Combine(chosen, "ITS PRO");
                _txtPath.Text = chosen;
            }
        };
        Grid.SetColumn(_btnBrowse, 1);

        pathRow.Children.Add(_txtPath);
        pathRow.Children.Add(_btnBrowse);
        folderStack.Children.Add(_lblPathHeader);
        folderStack.Children.Add(pathRow);
        _folderCard.Child = folderStack;
        root.Children.Add(_folderCard);

        // === OPTIONS CARD ===
        _optionsCard = new Border
        {
            CornerRadius = new CornerRadius(11),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(14, 11, 14, 11),
            Margin = new Thickness(0, 0, 0, 10)
        };
        StackPanel optStack = new();
        _chkDesktop = new CheckBox { IsChecked = true, FontSize = 13, Margin = new Thickness(0, 2, 0, 7), Cursor = Cursors.Hand };
        _chkStartMenu = new CheckBox { IsChecked = true, FontSize = 13, Margin = new Thickness(0, 0, 0, 7), Cursor = Cursors.Hand };
        _chkLaunchNow = new CheckBox { IsChecked = true, FontSize = 13, Margin = new Thickness(0, 0, 0, 2), Cursor = Cursors.Hand };
        optStack.Children.Add(_chkDesktop);
        optStack.Children.Add(_chkStartMenu);
        optStack.Children.Add(_chkLaunchNow);
        _optionsCard.Child = optStack;
        root.Children.Add(_optionsCard);

        // === ZERO-DATA-LOSS & UNINSTALL GUARANTEE PILL ===
        _guaranteeBox = new Border
        {
            CornerRadius = new CornerRadius(9),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 8, 12, 8),
            Margin = new Thickness(0, 0, 0, 14)
        };
        _lblGuarantee = new TextBlock { FontSize = 12, TextWrapping = TextWrapping.Wrap, LineHeight = 18.5 };
        _guaranteeBox.Child = _lblGuarantee;
        root.Children.Add(_guaranteeBox);

        // === PROGRESS BAR & STATUS ===
        _lblStatus = new TextBlock { FontSize = 12.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 6) };
        _progressBar = new ProgressBar
        {
            Minimum = 0,
            Maximum = 100,
            Value = 0,
            Height = 8,
            BorderThickness = new Thickness(0),
            Foreground = BrushHex("#10B981"),
            Margin = new Thickness(0, 0, 0, 16)
        };
        root.Children.Add(_lblStatus);
        root.Children.Add(_progressBar);

        // === FOOTER: TELEGRAM LINK + INSTALL / CANCEL BUTTONS ===
        Grid footer = new();
        footer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        footer.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _lblTelegram = new TextBlock
        {
            FontSize = 12,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#0284C7"),
            VerticalAlignment = VerticalAlignment.Center,
            Cursor = Cursors.Hand
        };
        _lblTelegram.MouseLeftButtonUp += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo { FileName = "https://t.me/KHIVISAL", UseShellExecute = true }); } catch { }
        };
        Grid.SetColumn(_lblTelegram, 0);

        StackPanel btnPanel = new() { Orientation = Orientation.Horizontal };
        _btnCancel = CreateStyledButton("Cancel", 95, new Thickness(14, 9, 14, 9));
        _btnCancel.Margin = new Thickness(0, 0, 10, 0);
        _btnCancel.Click += (_, _) => { if (!_isInstalling) Close(); };

        _btnPrimary = CreatePrimaryCtaButton();
        _btnPrimary.Click += async (_, _) => await OnPrimaryActionAsync();

        btnPanel.Children.Add(_btnCancel);
        btnPanel.Children.Add(_btnPrimary);
        Grid.SetColumn(btnPanel, 1);

        footer.Children.Add(_lblTelegram);
        footer.Children.Add(btnPanel);
        root.Children.Add(footer);

        _outerCard.Child = root;
        Content = _outerCard;

        ApplyTheme();
        ApplyText();
    }

    private static SolidColorBrush BrushHex(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));

    private Button CreateStyledButton(object content, double minWidth, Thickness padding)
    {
        Button btn = new()
        {
            Content = content,
            MinWidth = minWidth,
            Padding = padding,
            FontSize = 12.5,
            FontWeight = FontWeights.SemiBold,
            BorderThickness = new Thickness(1),
            Cursor = Cursors.Hand
        };
        btn.Template = BuildRoundedButtonTemplate(8);
        return btn;
    }

    private static Button CreatePrimaryCtaButton()
    {
        Button btn = new()
        {
            MinWidth = 175,
            Padding = new Thickness(18, 9, 18, 9),
            FontSize = 13,
            FontWeight = FontWeights.Bold,
            Foreground = Brushes.White,
            BorderThickness = new Thickness(1),
            BorderBrush = BrushHex("#34D399"),
            Cursor = Cursors.Hand,
            Background = new LinearGradientBrush(
                (Color)ColorConverter.ConvertFromString("#10B981"),
                (Color)ColorConverter.ConvertFromString("#047857"),
                45)
        };
        btn.Template = BuildRoundedButtonTemplate(9);
        return btn;
    }

    private static ControlTemplate BuildRoundedButtonTemplate(double radius)
    {
        FrameworkElementFactory bd = new(typeof(Border));
        bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(radius));
        bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

        FrameworkElementFactory cp = new(typeof(ContentPresenter));
        cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        bd.AppendChild(cp);

        return new ControlTemplate(typeof(Button)) { VisualTree = bd };
    }

    private void ApplyTheme()
    {
        bool l = _isLightMode;
        _sunPath.Visibility = l ? Visibility.Collapsed : Visibility.Visible;
        _moonPath.Visibility = l ? Visibility.Visible : Visibility.Collapsed;

        _outerCard.Background = BrushHex(l ? "#FFFFFF" : "#0D1528");
        _outerCard.BorderBrush = BrushHex(l ? "#CBD5E1" : "#283B66");

        Brush textPri = BrushHex(l ? "#0F172A" : "#F8FAFC");
        Brush textSec = BrushHex(l ? "#334155" : "#94A3B8");
        Brush cardBg = BrushHex(l ? "#F8FAFC" : "#131F3A");
        Brush cardBd = BrushHex(l ? "#CBD5E1" : "#263A66");
        Brush btnBg = BrushHex(l ? "#F1F5F9" : "#1B2A4A");

        _lblTitle.Foreground = textPri;
        _lblSub.Foreground = BrushHex(l ? "#0284C7" : "#22D3EE");
        _lblPathHeader.Foreground = textSec;
        _lblStatus.Foreground = textPri;

        _folderCard.Background = cardBg;
        _folderCard.BorderBrush = cardBd;
        _optionsCard.Background = cardBg;
        _optionsCard.BorderBrush = cardBd;

        _txtPath.Background = BrushHex(l ? "#FFFFFF" : "#080D1A");
        _txtPath.Foreground = textPri;
        _txtPath.BorderBrush = cardBd;

        _chkDesktop.Foreground = textPri;
        _chkStartMenu.Foreground = textPri;
        _chkLaunchNow.Foreground = textPri;

        _guaranteeBox.Background = BrushHex(l ? "#ECFDF5" : "#0E2D26");
        _guaranteeBox.BorderBrush = BrushHex("#10B981");
        _lblGuarantee.Foreground = BrushHex(l ? "#065F46" : "#6EE7B7");

        _progressBar.Background = BrushHex(l ? "#E2E8F0" : "#080D1A");

        foreach (FrameworkElement el in new FrameworkElement[] { _btnBrowse, _btnCancel, _btnTheme })
        {
            if (el is Button b)
            {
                b.Background = btnBg;
                b.BorderBrush = cardBd;
                b.Foreground = textPri;
            }
        }
    }

    private void ApplyText()
    {
        bool kh = _isKhmer;
        _txtLangBadge.Text = kh ? "KH" : "EN";
        _lblTitle.Text = kh ? "ដំឡើងកម្មវិធី ITS PRO" : "Install ITS PRO";
        _lblSub.Text = kh
            ? "ជំនួយការ IT Support ឆ្លាតវៃ, ការពារ Anti-Hack, Network & CCTV (2026–2027)"
            : "2026–2027 Smart IT Support, Cyber Anti-Hack, Network & CCTV Suite";
        _lblPathHeader.Text = kh ? "ទីតាំងថតដំឡើង (INSTALLATION FOLDER):" : "INSTALLATION FOLDER:";
        _btnBrowse.Content = kh ? "📂 ជ្រើសរើស..." : "📂 Browse...";

        _chkDesktop.Content = kh
            ? "បង្កើតរូប Shortcut កម្មវិធីលើអេក្រង់ Desktop"
            : "Create ITS PRO shortcut on Desktop";
        _chkStartMenu.Content = kh
            ? "បង្កើតក្នុងបញ្ជី Start Menu (រួមទាំងសៀវភៅណែនាំ PDF & Uninstall)"
            : "Create Start Menu shortcuts (including PDF User Guide & Uninstaller)";
        _chkLaunchNow.Content = kh
            ? "បើកដំណើរការកម្មវិធី ITS PRO ភ្លាមក្រោយដំឡើងរួច"
            : "Launch ITS PRO immediately after installation";

        _lblGuarantee.Text = kh
            ? "🔒 សុវត្ថិភាព 100%៖ មិនប៉ះពាល់ឯកសារសំខាន់លើម៉ាស៊ីន និងអាចលុបការដំឡើងវិញ (Uninstall) បានគ្រប់ពេលក្នុង Windows Settings -> Apps។"
            : "🔒 100% Zero-Data-Loss Safe: Never modifies personal files, and includes a clean 1-click Uninstaller in Windows Settings -> Apps.";

        if (!_isInstalling && !_isFinished)
        {
            _lblStatus.Text = kh ? "រួចរាល់សម្រាប់ដំឡើង (ទំហំ ~64 MB)។" : "Ready to install (~64 MB standalone package).";
            _btnPrimary.Content = kh ? "⚡ ដំឡើងឥឡូវនេះ" : "⚡ Install Now";
        }
        else if (_isFinished)
        {
            _lblStatus.Text = kh ? "✅ បានដំឡើង ITS PRO v5.4 ដោយជោគជ័យ!" : "✅ ITS PRO v5.4 installed successfully!";
            _btnPrimary.Content = kh ? "🚀 បើកកម្មវិធី / បញ្ចប់" : "🚀 Finish";
        }

        _btnCancel.Content = kh ? "បោះបង់" : "Cancel";
        _lblTelegram.Text = "✈️ Telegram: @KHIVISAL";
    }

    private async Task OnPrimaryActionAsync()
    {
        string targetDir = _txtPath.Text.Trim();
        if (string.IsNullOrWhiteSpace(targetDir)) return;

        if (_isFinished)
        {
            if (_chkLaunchNow.IsChecked == true)
            {
                string exe = IOPath.Combine(targetDir, "ITS.exe");
                if (File.Exists(exe))
                    Process.Start(new ProcessStartInfo { FileName = exe, WorkingDirectory = targetDir, UseShellExecute = true });
            }
            Close();
            return;
        }

        if (_isInstalling) return;
        _isInstalling = true;
        _btnPrimary.IsEnabled = false;
        _btnCancel.IsEnabled = false;
        _btnBrowse.IsEnabled = false;
        _txtPath.IsReadOnly = true;

        try
        {
            var prog = new Progress<(double Percent, string StatusEn, string StatusKh)>(p =>
            {
                _progressBar.Value = p.Percent;
                _lblStatus.Text = _isKhmer ? p.StatusKh : p.StatusEn;
            });

            await Program.InstallPayloadAsync(
                targetDir,
                createDesktopShortcut: _chkDesktop.IsChecked == true,
                createStartMenuShortcut: _chkStartMenu.IsChecked == true,
                registerUninstaller: true,
                progress: prog);

            _isFinished = true;
            _progressBar.Value = 100;
            ApplyText();

            if (_chkLaunchNow.IsChecked == true)
            {
                string exe = IOPath.Combine(targetDir, "ITS.exe");
                if (File.Exists(exe))
                    Process.Start(new ProcessStartInfo { FileName = exe, WorkingDirectory = targetDir, UseShellExecute = true });
                await Task.Delay(700);
                Close();
                return;
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                (_isKhmer ? "មិនអាចដំឡើងបានទេ៖ " : "Installation error: ") + ex.Message,
                "ITS PRO Setup",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        finally
        {
            _isInstalling = false;
            _btnPrimary.IsEnabled = true;
            if (!_isFinished)
            {
                _btnCancel.IsEnabled = true;
                _btnBrowse.IsEnabled = true;
                _txtPath.IsReadOnly = false;
            }
        }
    }
}
