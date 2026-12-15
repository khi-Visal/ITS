using System.Windows;

namespace ITS;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, args) =>
        {
            ItsDialog.Info(
                MainWindow,
                "ITS — Safe Recovery",
                $"An unexpected error occurred (your files were not touched):\n\n{args.Exception.Message}",
                isSuccess: false);
            args.Handled = true;
        };
    }
}
